/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * secex control interface: ioctls on /dev/secex.
 *
 * Shared by the module, the loader and the tests. The device is root-only.
 * A loader builds one bundle, installs it with SECEX_IOC_INSTALL and exits;
 * the module validates it, registers the probes and freezes it. Nothing in
 * an installed bundle can be changed afterwards.
 */
#ifndef _SECEX_UAPI_H
#define _SECEX_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

/*
 * Version 3: a script the policy does not know ends the process that enters
 * it. Under version 2 it ran in the deny profile, or the bundle chose. The
 * layout is the same; the number changed so that a module and a loader that
 * disagree about this refuse each other.
 */
#define SECEX_ABI_VERSION	3
#define SECEX_BUNDLE_MAGIC	0x58454353	/* "SCEX" */
#define SECEX_BUNDLE_MAX	(16u << 20)	/* bytes */

/*
 * A profile is a bitmap over native x86-64 syscall numbers: syscall n is bit
 * n % 8 of byte n / 8, and a set bit allows it.
 */
#define SECEX_NR_SYSCALLS	512
#define SECEX_PROFILE_BYTES	(SECEX_NR_SYSCALLS / 8)

#define SECEX_MAX_PROFILES	4096
#define SECEX_MAX_PROBES	16
#define SECEX_PATH_MAX		256

/*
 * What happens to a syscall the current profile does not list: a miss. In
 * every mode the module records which profile missed which syscall, see
 * SECEX_IOC_MISSES. The audit log gets one record for the first time a
 * profile misses a syscall, and one for every kill.
 */
enum secex_mode {
	SECEX_MODE_LOG = 0,		/* let it run */
	SECEX_MODE_ERRNO = 1,		/* fail it with EPERM */
	SECEX_MODE_KILL = 2,		/* kill the process */
};

/*
 * What a probe site reports.
 *
 * Request-Aware uses the first two: a request start puts the task in the
 * profile of its entry script, a request end in the idle profile.
 *
 * Script-Aware adds the other two. A script enter looks up the transition
 * (current profile, script), remembers the current profile on the task's
 * stack and moves to the transition's target; a script exit goes back to the
 * profile remembered last. A request start or end empties the stack.
 *
 * An enter that finds no transition is recorded, see SECEX_IOC_TRANS. In log
 * mode the task moves to the profile the entry table gives the script, the
 * default profile if it has none, and the exit goes back to where the task
 * was. In errno and kill mode a script that has an entry moves the task to
 * the deny profile, or as enum secex_no_trans says, until the exit. A script
 * that has no entry either does not run: see "A script the policy does not
 * know" below.
 *
 * The stack holds SECEX_STACK_MAX (16) profiles. A deeper enter is counted
 * and changes nothing: the task stays in the profile it is in until the
 * exits have brought it back to that depth. An exit with no script open is
 * ignored, and so is an enter or exit of a task that is not tagged.
 */
enum secex_event {
	SECEX_EV_REQUEST_START = 0,	/* arg: hash of the entry script */
	SECEX_EV_REQUEST_END = 1,
	SECEX_EV_SCRIPT_ENTER = 2,	/* arg: hash of the script entered */
	SECEX_EV_SCRIPT_EXIT = 3,
};

/*
 * What a script enter without a transition does in errno and kill mode, for
 * a script that has an entry: the policy knows the script, and has not seen
 * it entered from here.
 */
enum secex_no_trans {
	SECEX_NO_TRANS_DENY = 0,	/* the deny profile */
	SECEX_NO_TRANS_FOLLOW = 1,	/* the profile its entry gives it */
};

/*
 * A script the policy does not know: no transition leads to it from the
 * profile the task is in, and the entry table does not have it. For a policy
 * that names every script of the application, that is a file that was not
 * there when the policy was made, such as one uploaded since.
 *
 * Such a script does not run, and a bundle has no say in that. In errno and
 * kill mode the task gets SIGKILL from the enter's probe hit, so the process
 * ends before the script's first instruction: the script can make no syscall
 * and can leave nothing behind for other code to run later. This also holds
 * past the stack's depth, and for an enter whose argument cannot be read,
 * which names no script. Log mode kills nothing: a recording takes the enter
 * as it comes.
 *
 * So a bundle with a script enter probe needs an entry, or a transition from
 * wherever it is entered, for every script that may run. That includes
 * SECEX_SCRIPT_EVAL if the application evals.
 */

/*
 * Where a probe's argument is when the site traps (a USDT argument spec).
 * The value found there is cut to size bytes, then zero-extended, or
 * sign-extended when is_signed is set. A request start whose argument cannot
 * be read, because the memory is not mapped, starts in the default profile.
 */
enum secex_arg_kind {
	SECEX_ARG_NONE = 0,		/* the event has no argument */
	SECEX_ARG_CONST = 1,		/* value itself */
	SECEX_ARG_REG = 2,		/* register at reg_off */
	SECEX_ARG_REG_DEREF = 3,	/* user memory at register + value */
};

struct secex_arg {
	__u64 value;		/* constant, or offset added to the register */
	__u16 reg_off;		/* offset of the register in struct pt_regs */
	__u8 kind;		/* enum secex_arg_kind */
	__u8 size;		/* 1, 2, 4 or 8 bytes; arguments are integers */
	__u8 is_signed;
	__u8 pad[3];
};

struct secex_probe_desc {
	__u64 offset;		/* file offset of the probe site */
	__u64 ref_ctr_offset;	/* file offset of the USDT semaphore, or 0 */
	__u32 event;		/* enum secex_event */
	__u32 pad;
	struct secex_arg arg;
};

/*
 * A script is named by a 64-bit number, which the module only compares. By
 * convention it is the SHA-256 of the script's path, of which the first 8
 * bytes are read as a big-endian number; the path is the absolute one with
 * symbolic links resolved, as the PHP worker sees it. php_secex computes it
 * at run time and secex-load from a policy's "entry" lines.
 *
 * Code that has no file, which for PHP is eval'd code, is reported as one
 * script with the number below. No path is expected to hash to it.
 */
#define SECEX_SCRIPT_EVAL	1ULL

/*
 * Request-Aware: the profile a request starts in, by entry script. For
 * Script-Aware it also says which profile is a script's own, which is where
 * log mode sends an enter that has no transition.
 */
struct secex_entry_desc {
	__u64 script;		/* hash of the script path */
	__u16 profile;
	__u16 pad[3];
};

/* Script-Aware: a task in profile "from" that enters "script" moves to "to". */
struct secex_trans_desc {
	__u64 script;
	__u16 from;
	__u16 to;
	__u32 pad;
};

/*
 * A bundle is this header followed by four tables, in this order:
 *
 *   profiles  nr_profiles * SECEX_PROFILE_BYTES
 *   entries   nr_entries  * struct secex_entry_desc, sorted by script
 *   trans     nr_trans    * struct secex_trans_desc, sorted by (from, script)
 *   probes    nr_probes   * struct secex_probe_desc
 *
 * The module refuses a bundle as a whole unless:
 *
 *   - size is the header plus exactly these four tables;
 *   - there is at least one profile, and every profile id in the header and
 *     in the tables is below nr_profiles (a bundle without script probes
 *     still names a deny profile; any profile will do);
 *   - both sorted tables are strictly sorted, so no key appears twice;
 *   - every pad field is zero;
 *   - probe_path is empty when nr_probes is 0, and otherwise names a regular
 *     file that holds every probe's offset and ref_ctr_offset, with no two
 *     probes at the same offset and every ref_ctr_offset even.
 */
struct secex_bundle_hdr {
	__u32 magic;
	__u32 version;
	__u32 size;		/* whole bundle in bytes, header included */
	__u32 mode;		/* enum secex_mode */
	__u16 nr_profiles;
	__u16 idle_profile;	/* a tagged task between two requests */
	__u16 default_profile;	/* entry script without a profile of its own */
	__u16 nr_probes;
	__u32 nr_entries;
	__u32 nr_trans;
	__u16 deny_profile;	/* a script entered without a transition */
	__u16 no_trans;		/* enum secex_no_trans */
	__u16 pad[2];
	char probe_path[SECEX_PATH_MAX];	/* object holding the probe sites */
};

struct secex_install {
	__u64 bundle;		/* user pointer to the bundle */
	__u32 size;
	__u32 pad;
};

struct secex_status {
	__u32 abi_version;
	__u32 installed;
	__u32 mode;
	__u32 nr_profiles;
	__u32 nr_probes;
	__u32 tagged_tasks;
	__u64 misses;		/* syscalls not in the current profile */
	__u64 no_trans;		/* script enters that found no transition */
	__u64 deep_enters;	/* script enters beyond the stack's depth */
};

/*
 * What each profile missed since the install: the syscalls that tasks made
 * while in the profile and that it does not list. The module copies to buf a
 * table laid out like a bundle's profile table, nr_profiles *
 * SECEX_PROFILE_BYTES, in which a set bit is a missed syscall. A profile
 * recorded in log mode is therefore its own bytes ORed with these.
 *
 * nr_profiles must be the installed bundle's. A miss is keyed by the profile
 * the task was in, whatever event put it there. One that has no bit, an ia32
 * or x32 syscall or a number of SECEX_NR_SYSCALLS and above, only counts in
 * secex_status.misses. Bits are never cleared: a new recording is a new
 * module load.
 */
struct secex_misses {
	__u64 buf;		/* user pointer to the table */
	__u32 nr_profiles;
	__u32 pad;
};

#define SECEX_IOC_MAGIC		0x17

#define SECEX_IOC_INSTALL	_IOW(SECEX_IOC_MAGIC, 1, struct secex_install)
#define SECEX_IOC_STATUS	_IOR(SECEX_IOC_MAGIC, 2, struct secex_status)
/*
 * Test hook: tag the calling task itself and start it in the given profile.
 * However a task is tagged, by this or by its first request start, it also
 * gets no_new_privs (see prctl(2)): from then on an execve cannot give it
 * or its children more privileges.
 */
#define SECEX_IOC_TAG_SELF	_IOW(SECEX_IOC_MAGIC, 3, __u32)
#define SECEX_IOC_MISSES	_IOW(SECEX_IOC_MAGIC, 4, struct secex_misses)

/*
 * The script enters that found no transition since the install: one bit for
 * each pair of the profile the task was in and the script's own profile,
 * which is the one the entry table gives it, or the default profile for a
 * script without an entry. The module copies to buf a bitmap of
 * SECEX_TRANS_BYTES(nr_profiles) bytes, in which the pair (from, own) is bit
 * from * nr_profiles + own, counted as in a profile: bit n % 8 of byte n / 8.
 *
 * In log mode these are the transitions a policy lacks for what ran; in
 * errno and kill mode, the enters that were sent to the deny profile or,
 * with SECEX_NO_TRANS_FOLLOW, to the script's own, each of which the kernel
 * log also names the first time, and the enters that ended the process
 * because the script has no entry, each of which the kernel log names. A
 * deeper enter than the stack holds is not recorded. Bits are never cleared.
 * The argument is as for SECEX_IOC_MISSES.
 */
#define SECEX_TRANS_BYTES(n)	((((__u64)(n) * (n) + 63) / 64) * 8)
#define SECEX_IOC_TRANS		_IOW(SECEX_IOC_MAGIC, 5, struct secex_misses)

#endif /* _SECEX_UAPI_H */
