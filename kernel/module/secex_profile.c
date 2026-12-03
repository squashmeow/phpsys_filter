// SPDX-License-Identifier: GPL-2.0
/*
 * secex: reading in the policy, and looking things up in it.
 *
 * At install, secex_set_parse() checks the policy the loader passed in and
 * builds the module's copy of it. After that the policy is only read. The
 * lookups at the end of this file find a script's own profile, and the
 * profile a task moves to when it enters a script from a given profile.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bsearch.h>
#include <linux/build_bug.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "secex.h"

/*
 * Every check of the policy is in this file and runs once, at install, so
 * that the probe and syscall paths never have to check anything. A policy
 * that fails one check is refused as a whole, and the kernel log names the
 * check.
 */
#define secex_refuse(fmt, ...) \
	({ pr_info("bundle refused: " fmt "\n", ##__VA_ARGS__); -EINVAL; })

/* The header is consistent and the four tables end where the policy does. */
static int secex_hdr_check(const struct secex_bundle_hdr *hdr, size_t size)
{
	u64 want;

	if (size < sizeof(*hdr))
		return secex_refuse("%zu bytes is less than a header", size);
	if (hdr->magic != SECEX_BUNDLE_MAGIC)
		return secex_refuse("magic is %#x", hdr->magic);
	if (hdr->version != SECEX_ABI_VERSION)
		return secex_refuse("ABI version %u, this module has %u",
				    hdr->version, SECEX_ABI_VERSION);
	if (hdr->size != size)
		return secex_refuse("header says %u bytes, the ioctl %zu",
				    hdr->size, size);
	if (hdr->mode > SECEX_MODE_KILL)
		return secex_refuse("unknown mode %u", hdr->mode);
	if (!hdr->nr_profiles || hdr->nr_profiles > SECEX_MAX_PROFILES)
		return secex_refuse("%u profiles, need 1 to %u",
				    hdr->nr_profiles, SECEX_MAX_PROFILES);
	if (hdr->nr_probes > SECEX_MAX_PROBES)
		return secex_refuse("%u probes, at most %u",
				    hdr->nr_probes, SECEX_MAX_PROBES);
	if (hdr->idle_profile >= hdr->nr_profiles)
		return secex_refuse("idle profile %u does not exist",
				    hdr->idle_profile);
	if (hdr->default_profile >= hdr->nr_profiles)
		return secex_refuse("default profile %u does not exist",
				    hdr->default_profile);
	if (hdr->deny_profile >= hdr->nr_profiles)
		return secex_refuse("deny profile %u does not exist",
				    hdr->deny_profile);
	if (hdr->no_trans > SECEX_NO_TRANS_FOLLOW)
		return secex_refuse("unknown choice %u for an enter without a transition",
				    hdr->no_trans);
	if (memchr_inv(hdr->pad, 0, sizeof(hdr->pad)))
		return secex_refuse("header pad is not zero");

	want = sizeof(*hdr) +
	       (u64)hdr->nr_profiles * SECEX_PROFILE_BYTES +
	       (u64)hdr->nr_entries * sizeof(struct secex_entry_desc) +
	       (u64)hdr->nr_trans * sizeof(struct secex_trans_desc) +
	       (u64)hdr->nr_probes * sizeof(struct secex_probe_desc);
	if (want != size)
		return secex_refuse("the tables take %llu bytes of %zu",
				    want, size);

	return 0;
}

/*
 * In the policy the loader passes in, syscall n is bit n % 8 of byte n / 8
 * of its profile. A kernel bitmap has the same layout in memory on
 * little-endian x86-64, so the profiles are copied as they are.
 */
static int secex_parse_profiles(struct secex_set *set, const void *tab)
{
	static_assert(sizeof(struct secex_profile) == SECEX_PROFILE_BYTES);
#ifdef __BIG_ENDIAN
#error "profiles are copied as little-endian bitmaps"
#endif

	set->profiles = kvmemdup(tab, (size_t)set->nr_profiles *
				 SECEX_PROFILE_BYTES, GFP_KERNEL);
	if (!set->profiles)
		return -ENOMEM;

	/*
	 * What each profile missed: the same table again, empty. It has the
	 * same layout, so SECEX_IOC_MISSES copies it out as it is.
	 */
	set->missed = kvcalloc(set->nr_profiles, SECEX_PROFILE_BYTES,
			       GFP_KERNEL);
	if (!set->missed)
		return -ENOMEM;

	/* The script enters without a transition: a bit per pair of profiles. */
	set->no_trans = kvzalloc(SECEX_TRANS_BYTES(set->nr_profiles), GFP_KERNEL);
	return set->no_trans ? 0 : -ENOMEM;
}

static int secex_parse_entries(struct secex_set *set,
			       const struct secex_entry_desc *tab, u32 nr)
{
	u32 i;

	if (!nr)
		return 0;

	set->entries = kvmalloc_array(nr, sizeof(*set->entries), GFP_KERNEL);
	if (!set->entries)
		return -ENOMEM;
	set->nr_entries = nr;

	for (i = 0; i < nr; i++) {
		const struct secex_entry_desc *d = &tab[i];

		if (memchr_inv(d->pad, 0, sizeof(d->pad)))
			return secex_refuse("entry %u: pad is not zero", i);
		if (d->profile >= set->nr_profiles)
			return secex_refuse("entry %u: profile %u does not exist",
					    i, d->profile);
		if (i && d->script <= tab[i - 1].script)
			return secex_refuse("entry %u: not sorted by script", i);

		set->entries[i].script = d->script;
		set->entries[i].profile = d->profile;
	}

	return 0;
}

static int secex_parse_trans(struct secex_set *set,
			     const struct secex_trans_desc *tab, u32 nr)
{
	u32 i;

	if (!nr)
		return 0;

	set->trans = kvmalloc_array(nr, sizeof(*set->trans), GFP_KERNEL);
	if (!set->trans)
		return -ENOMEM;
	set->nr_trans = nr;

	for (i = 0; i < nr; i++) {
		const struct secex_trans_desc *d = &tab[i], *prev = d - 1;

		if (d->pad)
			return secex_refuse("transition %u: pad is not zero", i);
		if (d->from >= set->nr_profiles || d->to >= set->nr_profiles)
			return secex_refuse("transition %u: profile %u or %u does not exist",
					    i, d->from, d->to);
		if (i && (d->from < prev->from ||
			  (d->from == prev->from && d->script <= prev->script)))
			return secex_refuse("transition %u: not sorted by (from, script)",
					    i);

		set->trans[i].script = d->script;
		set->trans[i].from = d->from;
		set->trans[i].to = d->to;
	}

	return 0;
}

static bool secex_arg_ok(const struct secex_arg *arg)
{
	if (arg->kind > SECEX_ARG_REG_DEREF || arg->is_signed > 1 ||
	    memchr_inv(arg->pad, 0, sizeof(arg->pad)))
		return false;
	if (arg->kind == SECEX_ARG_NONE)
		return true;

	if (arg->size != 1 && arg->size != 2 && arg->size != 4 &&
	    arg->size != 8)
		return false;
	if (arg->kind == SECEX_ARG_CONST)
		return true;

	/* The register is one whole slot of struct pt_regs. */
	return arg->reg_off % sizeof(unsigned long) == 0 &&
	       arg->reg_off < sizeof(struct pt_regs);
}

/*
 * A policy has a probe_path exactly when it has probes. The path is resolved
 * here, in the context of the installing process, and stays referenced in
 * set->probe_path until secex_set_free().
 */
static int secex_parse_probes(struct secex_set *set,
			      const struct secex_bundle_hdr *hdr,
			      const struct secex_probe_desc *tab)
{
	size_t len = strnlen(hdr->probe_path, sizeof(hdr->probe_path));
	u32 nr = hdr->nr_probes;
	u64 fsize;
	u32 i, j;
	int ret;

	if (len == sizeof(hdr->probe_path))
		return secex_refuse("probe_path is not NUL-terminated");
	if (!nr)
		return len ? secex_refuse("probe_path without probes") : 0;
	if (!len)
		return secex_refuse("probes without a probe_path");

	ret = kern_path(hdr->probe_path, LOOKUP_FOLLOW, &set->probe_path);
	if (ret) {
		pr_info("bundle refused: probe_path does not resolve (%d)\n",
			ret);
		return ret;
	}
	if (!d_is_reg(set->probe_path.dentry))
		return secex_refuse("probe_path is not a regular file");
	fsize = i_size_read(d_real_inode(set->probe_path.dentry));

	set->probes = kvcalloc(nr, sizeof(*set->probes), GFP_KERNEL);
	if (!set->probes)
		return -ENOMEM;
	set->nr_probes = nr;

	for (i = 0; i < nr; i++) {
		const struct secex_probe_desc *d = &tab[i];
		struct secex_probe *probe = &set->probes[i];

		if (d->pad)
			return secex_refuse("probe %u: pad is not zero", i);
		if (d->event > SECEX_EV_SCRIPT_EXIT)
			return secex_refuse("probe %u: unknown event %u",
					    i, d->event);
		if (d->offset >= fsize || d->ref_ctr_offset >= fsize)
			return secex_refuse("probe %u: offset outside the %llu-byte file",
					    i, fsize);
		/* The kernel adds to a short there, which must not cross a page. */
		if (d->ref_ctr_offset % sizeof(short))
			return secex_refuse("probe %u: semaphore offset is odd", i);
		if (!secex_arg_ok(&d->arg))
			return secex_refuse("probe %u: bad argument spec", i);
		for (j = 0; j < i; j++)
			if (tab[j].offset == d->offset)
				return secex_refuse("probes %u and %u: same offset",
						    j, i);

		probe->offset = d->offset;
		probe->ref_ctr_offset = d->ref_ctr_offset;
		probe->event = d->event;
		probe->arg = d->arg;
	}

	return 0;
}

/*
 * Check the policy the loader passed in (layout in ../uapi/secex_uapi.h) and
 * build the module's copy of it. The input is already in kernel memory,
 * copied by secex_ioc_install(), and aligned for u64, as kvmalloc() memory
 * is.
 *
 * Returns the policy, or an ERR_PTR: -EINVAL for a policy that breaks a rule
 * of the format, the lookup's error for a probe_path that does not resolve.
 */
struct secex_set *secex_set_parse(const void *bundle, size_t size)
{
	const struct secex_bundle_hdr *hdr = bundle;
	struct secex_set *set;
	const void *tab;
	int ret;

	ret = secex_hdr_check(hdr, size);
	if (ret)
		return ERR_PTR(ret);

	set = kzalloc(sizeof(*set), GFP_KERNEL);
	if (!set)
		return ERR_PTR(-ENOMEM);

	set->mode = hdr->mode;
	set->nr_profiles = hdr->nr_profiles;
	set->idle = hdr->idle_profile;
	set->dflt = hdr->default_profile;
	set->deny = hdr->deny_profile;
	set->follow = hdr->no_trans == SECEX_NO_TRANS_FOLLOW;

	/* The tables follow the header back to back, in this order. */
	tab = hdr + 1;
	ret = secex_parse_profiles(set, tab);
	if (ret)
		goto err;

	tab += (size_t)hdr->nr_profiles * SECEX_PROFILE_BYTES;
	ret = secex_parse_entries(set, tab, hdr->nr_entries);
	if (ret)
		goto err;

	tab += (size_t)hdr->nr_entries * sizeof(struct secex_entry_desc);
	ret = secex_parse_trans(set, tab, hdr->nr_trans);
	if (ret)
		goto err;

	tab += (size_t)hdr->nr_trans * sizeof(struct secex_trans_desc);
	ret = secex_parse_probes(set, hdr, tab);
	if (ret)
		goto err;

	return set;

err:
	secex_set_free(set);
	return ERR_PTR(ret);
}

void secex_set_free(struct secex_set *set)
{
	if (!set)
		return;

	path_put(&set->probe_path);
	kvfree(set->probes);
	kvfree(set->trans);
	kvfree(set->entries);
	kvfree(set->no_trans);
	kvfree(set->missed);
	kvfree(set->profiles);
	kfree(set);
}

static int secex_entry_cmp(const void *key, const void *elt)
{
	const struct secex_entry *k = key, *e = elt;

	if (k->script != e->script)
		return k->script < e->script ? -1 : 1;
	return 0;
}

/*
 * The profile the entry table gives @script, which is the script's own, or
 * -ENOENT for a script the policy does not know.
 */
int secex_set_own(const struct secex_set *set, u64 script)
{
	const struct secex_entry key = { .script = script };
	const struct secex_entry *e;

	e = bsearch(&key, set->entries, set->nr_entries, sizeof(*e),
		    secex_entry_cmp);
	return e ? e->profile : -ENOENT;
}

/* The profile a request for @script starts in. */
u16 secex_set_entry(const struct secex_set *set, u64 script)
{
	int own = secex_set_own(set, script);

	return own < 0 ? set->dflt : own;
}

static int secex_trans_cmp(const void *key, const void *elt)
{
	const struct secex_trans *k = key, *t = elt;

	if (k->from != t->from)
		return k->from < t->from ? -1 : 1;
	if (k->script != t->script)
		return k->script < t->script ? -1 : 1;
	return 0;
}

/*
 * The profile that entering @script from profile @from leads to, or -ENOENT
 * when the set has no such move.
 */
int secex_set_transition(const struct secex_set *set, u16 from, u64 script)
{
	const struct secex_trans key = { .script = script, .from = from };
	const struct secex_trans *t;

	t = bsearch(&key, set->trans, set->nr_trans, sizeof(*t),
		    secex_trans_cmp);
	return t ? t->to : -ENOENT;
}
