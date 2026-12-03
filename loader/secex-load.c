// SPDX-License-Identifier: MIT
/*
 * secex-load: install a policy into the secex module, once, and exit.
 *
 *   secex-load POLICY      build the bundle POLICY describes and install it
 *   secex-load -n POLICY   build it, print what would be installed, stop
 *   secex-load -l FILE     list the USDT probe sites in FILE
 *   secex-load -H PATH     print the hash that names the script PATH
 *   secex-load -s          print the module's status
 *   secex-load -m POLICY   print what the profiles of the installed POLICY
 *                          missed, as "profile" lines to add to it, and the
 *                          script enters that found no transition, as
 *                          "transition" lines
 *
 * The policy file is described in policy.c, the probe sites in usdt.c and
 * the bundle in ../kernel/uapi/secex_uapi.h. Installing, -s and -m need
 * root; -n, -l and -H need nothing and do not touch the module.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include "loader.h"

void die(const char *fmt, ...)
{
	va_list ap;

	fputs("secex-load: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static void usage(void)
{
	fputs("usage: secex-load [-n] POLICY   install POLICY (-n: only show it)\n"
	      "       secex-load -l FILE       list the USDT probe sites in FILE\n"
	      "       secex-load -H PATH       print the hash that names the script PATH\n"
	      "       secex-load -s            print the module's status\n"
	      "       secex-load -m POLICY     print what the installed POLICY's profiles missed,\n"
	      "                                and the script enters that found no transition\n",
	      stderr);
	exit(2);
}

static int open_device(void)
{
	int fd = open("/dev/secex", O_RDWR);

	if (fd < 0)
		die("/dev/secex: %s%s", strerror(errno),
		    errno == ENOENT ? " (is secex.ko loaded?)" : "");
	return fd;
}

static void print_status(int fd)
{
	struct secex_status st;

	if (ioctl(fd, SECEX_IOC_STATUS, &st))
		die("status: %s", strerror(errno));

	printf("abi_version %u\n", st.abi_version);
	printf("installed %u\n", st.installed);
	if (st.installed) {
		printf("mode %s\n", st.mode <= SECEX_MODE_KILL ?
		       mode_names[st.mode] : "?");
		printf("profiles %u\n", st.nr_profiles);
		printf("probes %u\n", st.nr_probes);
	}
	printf("tagged_tasks %u\n", st.tagged_tasks);
	printf("misses %llu\n", (unsigned long long)st.misses);
	printf("no_trans %llu\n", (unsigned long long)st.no_trans);
	printf("deep_enters %llu\n", (unsigned long long)st.deep_enters);
}

static unsigned int count_bits(const __u8 *bytes, size_t len)
{
	unsigned int n = 0;
	size_t i;

	for (i = 0; i < len; i++)
		n += __builtin_popcount(bytes[i]);
	return n;
}

/*
 * The script enters that found no transition, printed as policy: one
 * "transition" line for each pair of the profile a task was in and the
 * script it entered. The module records the script by its own profile, the
 * one its "entry" line gives it, so a line can be written when exactly one
 * script has that profile, as in a policy with a profile per script. The
 * others are printed as comments.
 */
static void print_no_trans(int fd, const struct policy *p,
			   const struct secex_status *st)
{
	struct secex_misses req = { .nr_profiles = p->nr_profiles };
	size_t n = p->nr_profiles, from, own, e, bit;
	const struct policy_entry **script;
	unsigned int *scripts;
	__u8 *buf;

	if (!st->no_trans)
		return;

	buf = calloc(1, SECEX_TRANS_BYTES(n));
	script = calloc(n, sizeof(*script));
	scripts = calloc(n, sizeof(*scripts));
	if (!buf || !script || !scripts)
		die("out of memory");
	req.buf = (unsigned long)buf;
	if (ioctl(fd, SECEX_IOC_TRANS, &req))
		die("transitions: %s", strerror(errno));

	/* Which script, if it is only one, has each profile for its own. */
	for (e = 0; e < p->nr_entries; e++) {
		script[p->entries[e].profile] = &p->entries[e];
		scripts[p->entries[e].profile]++;
	}

	printf("# Script enters that found no transition (%llu of them): %s.\n",
	       (unsigned long long)st->no_trans,
	       st->mode == SECEX_MODE_LOG ?
	       "the script ran in its own profile" :
	       p->no_trans == SECEX_NO_TRANS_FOLLOW ?
	       "the script ran in its own profile, or the process was killed if it has no entry" :
	       "the script ran in the deny profile, or the process was killed if it has no entry");
	for (from = 0; from < n; from++) {
		for (own = 0; own < n; own++) {
			bit = from * n + own;
			if (!(buf[bit / 8] & 1u << (bit % 8)))
				continue;
			if (scripts[own] == 1)
				printf("transition %s %s %s\n",
				       p->profiles[from].name,
				       script[own]->label, p->profiles[own].name);
			else if (own == p->dflt && !scripts[own])
				printf("# from %s: a script that has no entry\n",
				       p->profiles[from].name);
			else
				printf("# from %s: one of the %u scripts of profile %s\n",
				       p->profiles[from].name, scripts[own],
				       p->profiles[own].name);
		}
	}
	free(scripts);
	free(script);
	free(buf);
}

/*
 * What the installed profiles missed, printed as policy: one "profile" line
 * per profile that missed something, with the syscalls it lacked. Added to
 * the policy that was installed, the lines give each profile what it missed.
 *
 * The module knows profiles by number and @p is what names them, so @p must
 * be the installed policy. All that can be checked is the number of profiles.
 */
static void print_misses(int fd, const struct policy *p, const char *path)
{
	struct secex_misses req = { .nr_profiles = p->nr_profiles };
	struct secex_status st;
	unsigned int nr;
	const char *name;
	__u8 *buf, *missed;
	size_t i;

	if (ioctl(fd, SECEX_IOC_STATUS, &st))
		die("status: %s", strerror(errno));
	if (!st.installed)
		die("no policy is installed");
	if (st.nr_profiles != p->nr_profiles)
		die("%s has %zu profiles and the installed policy %u: it is another policy",
		    path, p->nr_profiles, st.nr_profiles);

	buf = calloc(p->nr_profiles, SECEX_PROFILE_BYTES);
	if (!buf)
		die("out of memory");
	req.buf = (unsigned long)buf;
	if (ioctl(fd, SECEX_IOC_MISSES, &req))
		die("misses: %s", strerror(errno));

	printf("# What the profiles of %s missed, in mode %s (%llu misses).\n",
	       path, st.mode <= SECEX_MODE_KILL ? mode_names[st.mode] : "?",
	       (unsigned long long)st.misses);

	for (i = 0; i < p->nr_profiles; i++) {
		missed = buf + i * SECEX_PROFILE_BYTES;
		if (!count_bits(missed, SECEX_PROFILE_BYTES))
			continue;

		printf("profile %s", p->profiles[i].name);
		for (nr = 0; nr < SECEX_NR_SYSCALLS; nr++) {
			/* The bundle's bit order: bit nr % 8 of byte nr / 8. */
			if (!(missed[nr / 8] & 1u << (nr % 8)))
				continue;
			name = syscall_name(nr);
			if (name)
				printf(" %s", name);
			else
				printf(" %u", nr);
		}
		putchar('\n');
	}
	free(buf);

	print_no_trans(fd, p, &st);
}

static void list_sites(const char *path)
{
	struct usdt_file f;
	size_t i;

	usdt_read(path, &f);
	for (i = 0; i < f.nr_sites; i++) {
		const struct usdt_site *s = &f.sites[i];

		printf("%s:%s  offset %#llx  ", s->provider, s->name,
		       (unsigned long long)s->offset);
		if (s->sem_offset)
			printf("semaphore %#llx  ",
			       (unsigned long long)s->sem_offset);
		else
			printf("no semaphore  ");
		printf("args \"%s\"\n", s->args);
	}
	if (!f.nr_sites)
		printf("%s has no USDT probe sites\n", path);
}

/*
 * The probe table: one probe for every site of every probe an "on" line
 * names. A probe that the compiler inlined or duplicated has several sites,
 * and all of them report the same event.
 */
static unsigned int find_probes(const struct policy *p, const char *path,
				struct secex_probe_desc *probes, int show)
{
	struct usdt_file f;
	unsigned int nr = 0;
	size_t e, i;

	usdt_read(path, &f);

	for (e = 0; e < p->nr_events; e++) {
		const struct policy_event *ev = &p->events[e];
		unsigned int sites = 0;

		for (i = 0; i < f.nr_sites; i++) {
			const struct usdt_site *s = &f.sites[i];
			struct secex_probe_desc *d = &probes[nr];
			char spec[64] = "none";

			if (strcmp(s->provider, ev->provider) ||
			    strcmp(s->name, ev->name))
				continue;
			if (nr == SECEX_MAX_PROBES)
				die("more than %u probe sites", SECEX_MAX_PROBES);

			memset(d, 0, sizeof(*d));
			d->offset = s->offset;
			d->ref_ctr_offset = s->sem_offset;
			d->event = ev->event;
			if (ev->arg)
				usdt_arg(s, ev->arg, &d->arg, spec, sizeof(spec));
			nr++;
			sites++;

			if (show)
				printf("  probe %-13s %s:%s  offset %#llx  semaphore %#llx  script %s\n",
				       event_names[ev->event], s->provider,
				       s->name, (unsigned long long)d->offset,
				       (unsigned long long)d->ref_ctr_offset,
				       spec);
		}
		if (!sites)
			die("%s has no probe %s:%s (secex-load -l lists them)",
			    path, ev->provider, ev->name);
	}
	return nr;
}

/* Lay the policy out as the bundle the module takes. Returns its size. */
static __u32 build_bundle(const struct policy *p, void **bundle, int show)
{
	struct secex_probe_desc probes[SECEX_MAX_PROBES];
	struct secex_bundle_hdr *hdr;
	char path[PATH_MAX] = "";
	unsigned int nr_probes = 0;
	size_t size, i;
	__u8 *pos;

	if (show) {
		printf("mode %s, %zu profiles, %zu entries, %zu transitions\n",
		       mode_names[p->mode], p->nr_profiles, p->nr_entries,
		       p->nr_trans);
		if (count_bits(p->base, SECEX_PROFILE_BYTES))
			printf("base: %u syscalls, added to %zu of %zu profiles\n",
			       count_bits(p->base, SECEX_PROFILE_BYTES),
			       p->nr_based, p->nr_profiles);
	}

	if (p->probed_file) {
		/* The module resolves the path itself: give it one that does
		 * not depend on where the loader was started. */
		if (!realpath(p->probed_file, path))
			die("%s: %s", p->probed_file, strerror(errno));
		if (strlen(path) >= SECEX_PATH_MAX)
			die("%s: path longer than %u bytes", path,
			    SECEX_PATH_MAX - 1);
		if (show)
			printf("probes in %s\n", path);
		nr_probes = find_probes(p, path, probes, show);
	}

	size = sizeof(*hdr) + p->nr_profiles * SECEX_PROFILE_BYTES +
	       p->nr_entries * sizeof(struct secex_entry_desc) +
	       p->nr_trans * sizeof(*p->trans) + nr_probes * sizeof(probes[0]);
	if (size > SECEX_BUNDLE_MAX)
		die("the bundle would be %zu bytes, the limit is %u", size,
		    SECEX_BUNDLE_MAX);

	hdr = calloc(1, size);
	if (!hdr)
		die("out of memory");
	hdr->magic = SECEX_BUNDLE_MAGIC;
	hdr->version = SECEX_ABI_VERSION;
	hdr->size = size;
	hdr->mode = p->mode;
	hdr->nr_profiles = p->nr_profiles;
	hdr->idle_profile = p->idle;
	hdr->default_profile = p->dflt;
	hdr->deny_profile = p->deny;
	hdr->no_trans = p->no_trans;
	hdr->nr_probes = nr_probes;
	hdr->nr_entries = p->nr_entries;
	hdr->nr_trans = p->nr_trans;
	strcpy(hdr->probe_path, path);

	/* The four tables follow the header back to back, in this order. */
	pos = (__u8 *)(hdr + 1);
	for (i = 0; i < p->nr_profiles; i++) {
		memcpy(pos, p->profiles[i].allow, SECEX_PROFILE_BYTES);
		pos += SECEX_PROFILE_BYTES;
		if (show)
			printf("  profile %zu %s: %u syscalls%s%s\n", i,
			       p->profiles[i].name,
			       count_bits(p->profiles[i].allow,
					  SECEX_PROFILE_BYTES),
			       i == p->idle ? ", idle" : "",
			       i == p->dflt ? ", default" : "");
	}
	if (show && (p->nr_trans || p->no_trans))
		printf("  without a transition: %s, deny is profile %s; a script without an entry is not run\n",
		       no_trans_names[p->no_trans], p->profiles[p->deny].name);
	for (i = 0; i < p->nr_entries; i++) {
		struct secex_entry_desc d = {
			.script = p->entries[i].script,
			.profile = p->entries[i].profile,
		};

		memcpy(pos, &d, sizeof(d));
		pos += sizeof(d);
		if (show)
			printf("  entry %#018llx %s: profile %s\n",
			       (unsigned long long)d.script, p->entries[i].label,
			       p->profiles[d.profile].name);
	}
	if (p->nr_trans)
		memcpy(pos, p->trans, p->nr_trans * sizeof(*p->trans));
	pos += p->nr_trans * sizeof(*p->trans);
	for (i = 0; show && i < p->nr_trans; i++)
		printf("  transition from %s, script %#018llx: to %s\n",
		       p->profiles[p->trans[i].from].name,
		       (unsigned long long)p->trans[i].script,
		       p->profiles[p->trans[i].to].name);
	memcpy(pos, probes, nr_probes * sizeof(probes[0]));

	*bundle = hdr;
	return size;
}

int main(int argc, char **argv)
{
	struct secex_install req = { 0 };
	int dry_run = 0, list = 0, hash = 0, status = 0, misses = 0, opt, fd;
	struct policy policy;
	void *bundle;

	while ((opt = getopt(argc, argv, "nlHsm")) != -1) {
		switch (opt) {
		case 'n':
			dry_run = 1;
			break;
		case 'l':
			list = 1;
			break;
		case 'H':
			hash = 1;
			break;
		case 's':
			status = 1;
			break;
		case 'm':
			misses = 1;
			break;
		default:
			usage();
		}
	}
	if (dry_run + list + hash + status + misses > 1 ||
	    argc - optind != !status)
		usage();

	if (status) {
		print_status(open_device());
		return 0;
	}
	if (list) {
		list_sites(argv[optind]);
		return 0;
	}
	if (hash) {
		printf("%#018llx\n",
		       (unsigned long long)script_hash(argv[optind]));
		return 0;
	}

	policy_read(argv[optind], &policy);
	if (misses) {
		print_misses(open_device(), &policy, argv[optind]);
		return 0;
	}

	req.size = build_bundle(&policy, &bundle, dry_run);
	req.bundle = (unsigned long)bundle;
	if (dry_run) {
		printf("bundle of %u bytes, not installed\n", req.size);
		return 0;
	}

	fd = open_device();
	if (ioctl(fd, SECEX_IOC_INSTALL, &req))
		die("install: %s%s", strerror(errno),
		    errno == EBUSY ? " (a policy is already installed)" :
		    "; the kernel log gives the reason (dmesg | grep secex)");
	print_status(fd);
	return 0;
}
