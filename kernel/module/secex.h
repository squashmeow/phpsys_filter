/* SPDX-License-Identifier: GPL-2.0 */
/*
 * secex module internals.
 *
 * The control interface is in ../uapi/secex_uapi.h. The hook into seccomp is
 * <linux/secex.h>, which the series in ../patches adds to the kernel.
 */
#ifndef _SECEX_H
#define _SECEX_H

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/path.h>
#include <linux/secex.h>
#include <linux/types.h>
#include <linux/uprobes.h>

#include "../uapi/secex_uapi.h"

#ifndef CONFIG_SECEX
#error "secex needs a kernel built with CONFIG_SECEX, see kernel/patches"
#endif

/* One state of the automaton: the syscalls a task may make while in it. */
struct secex_profile {
	DECLARE_BITMAP(allow, SECEX_NR_SYSCALLS);
};

/* Request-Aware: the profile a request starts in, by entry script. */
struct secex_entry {
	u64 script;
	u16 profile;
};

/* Script-Aware: entering @script while in @from moves the task to @to. */
struct secex_trans {
	u64 script;
	u16 from;
	u16 to;
};

struct secex_set;

/* One probe site in the probed object and the event it reports. */
struct secex_probe {
	struct uprobe_consumer uc;
	struct uprobe *uprobe;		/* NULL while not registered */
	struct secex_set *set;
	loff_t offset;
	loff_t ref_ctr_offset;
	u32 event;			/* enum secex_event */
	struct secex_arg arg;
};

/*
 * The installed policy, built by secex_set_parse() from what the loader
 * passed in. Once installed it does not change at runtime; tasks only move
 * between its profiles. Two bitmaps are written while it runs, and they only record
 * what the policy lacked: @missed (syscalls a profile did not list) and
 * @no_trans (script enters that found no transition).
 */
struct secex_set {
	u32 mode;			/* enum secex_mode */
	u16 nr_profiles;
	u16 idle;
	u16 dflt;
	u16 deny;
	bool follow;			/* SECEX_NO_TRANS_FOLLOW */
	struct secex_profile *profiles;
	unsigned long *missed;		/* see secex_set_missed() */
	unsigned long *no_trans;	/* see secex_set_no_trans() */
	u32 nr_entries;
	struct secex_entry *entries;	/* sorted by script */
	u32 nr_trans;
	struct secex_trans *trans;	/* sorted by (from, script) */
	struct path probe_path;		/* keeps the probed inode referenced */
	u32 nr_probes;
	struct secex_probe *probes;
};

/*
 * The syscalls @profile missed: a bitmap of SECEX_NR_SYSCALLS bits, of which
 * bit nr is set once a task in @profile made syscall nr and the profile does
 * not list it. Bits are set by secex_check() and never cleared. The bitmaps
 * of all profiles are back to back, in the layout of the profile table.
 */
static inline unsigned long *secex_set_missed(const struct secex_set *set,
					      u16 profile)
{
	return set->missed +
	       (size_t)profile * BITS_TO_LONGS(SECEX_NR_SYSCALLS);
}

/*
 * The bit for a script enter that found no transition: the task was in @from
 * and the script's own profile is @own. The bitmap has nr_profiles bits for
 * each @from, back to back, which is the layout SECEX_IOC_TRANS copies out.
 */
static inline unsigned long secex_set_no_trans(const struct secex_set *set,
					       u16 from, u16 own)
{
	return (unsigned long)from * set->nr_profiles + own;
}

/* secex_main.c: the one installed set, and the counters */
extern atomic_t secex_tagged;
extern atomic64_t secex_misses;
extern atomic64_t secex_no_trans;
extern atomic64_t secex_deep_enters;

struct secex_set *secex_active(void);
int secex_install(const void *bundle, size_t size);

/* secex_profile.c: the frozen set */
struct secex_set *secex_set_parse(const void *bundle, size_t size);
void secex_set_free(struct secex_set *set);
int secex_set_own(const struct secex_set *set, u64 script);
u16 secex_set_entry(const struct secex_set *set, u64 script);
int secex_set_transition(const struct secex_set *set, u16 from, u64 script);

/* secex_event.c: uprobes on the probe sites */
int secex_probes_register(struct secex_set *set);
void secex_probes_unregister(struct secex_set *set);

/* secex_stack.c: the per-task state machine */
int secex_task_tag(struct secex_set *set, u16 profile);
void secex_task_event(struct secex_set *set, u32 event, const u64 *arg);

/* secex_filter.c: the seccomp side */
int secex_filter_register(void);
void secex_filter_unregister(void);

/* secex_ioctl.c: /dev/secex */
int secex_ioctl_init(void);
void secex_ioctl_exit(void);

#endif /* _SECEX_H */
