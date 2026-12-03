// SPDX-License-Identifier: GPL-2.0
/*
 * secex: the seccomp side.
 *
 * The kernel patch adds a hook to seccomp that calls into the module through
 * three callbacks, registered below. It calls them only for tagged tasks:
 * php-fpm workers that the module tagged on their first request.
 *
 *   check    runs on every syscall of a tagged task, after any ordinary
 *            seccomp filter has allowed it. Looks the syscall up in the
 *            task's current profile and returns what seccomp should do:
 *            allow it, log it, fail it with EPERM, or kill the process.
 *   fork     a tagged task forked. The child has a copy of the parent's
 *            state, so it is tagged too, in the same profile.
 *   release  a tagged task is exiting.
 *
 * Every tagged task holds a reference on the module, taken when it is tagged
 * or forked and dropped at release, so the module cannot be unloaded while
 * any tagged task is alive.
 *
 * These are the only calls from the patch into the module. Tagging a task
 * and moving it between profiles happen in the module's uprobe handlers
 * (secex_event.c and secex_stack.c), not here.
 */
#include <linux/audit.h>
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/nospec.h>
#include <linux/seccomp.h>

#include "secex.h"

/*
 * What seccomp does with a miss, a syscall the current profile does not
 * list. The policy sets one mode for all its profiles.
 */
static const u32 secex_mode_action[] = {
	/* Let the syscall run and log it. Used while recording. */
	[SECEX_MODE_LOG]	= SECCOMP_RET_LOG,
	/* Skip the syscall; it returns -1 with errno EPERM. */
	[SECEX_MODE_ERRNO]	= SECCOMP_RET_ERRNO | EPERM,
	/* Kill the worker process; php-fpm starts a new one. */
	[SECEX_MODE_KILL]	= SECCOMP_RET_KILL_PROCESS,
};

/*
 * The check callback: decide on one syscall of a tagged task. If the task's
 * current profile lists the syscall, allow it. If not, it is a miss: mark it
 * in the profile's @missed bitmap and return the action for the policy's
 * mode. The kernel carries out the action, and logs it if *@log is left
 * true.
 */
static u32 secex_check(const struct seccomp_data *sd, bool *log)
{
	const struct secex_task *st = &current->seccomp.secex;
	const struct secex_set *set = st->set;
	unsigned int nr = sd->nr;
	bool seen = false;

	/*
	 * Profiles hold native x86-64 numbers. An ia32 entry has another
	 * arch and an x32 number is far above the bitmap, so both miss.
	 */
	if (likely(sd->arch == AUDIT_ARCH_X86_64 && nr < SECEX_NR_SYSCALLS)) {
		unsigned long *missed;

		nr = array_index_nospec(nr, SECEX_NR_SYSCALLS);
		if (likely(test_bit(nr, set->profiles[st->cur].allow)))
			return SECCOMP_RET_ALLOW;

		/*
		 * The profile is the one the task is in, so this serves any
		 * event that moves tasks. A recording run starts from empty
		 * profiles and misses the same few syscalls on every CPU all
		 * the time: read the bit first, and write it only once.
		 */
		missed = secex_set_missed(set, st->cur);
		seen = test_bit(nr, missed) || test_and_set_bit(nr, missed);
	}

	atomic64_inc(&secex_misses);

	/*
	 * One audit record per profile and syscall is enough. A recording
	 * would otherwise write one for every syscall, and a worker that
	 * keeps trying a refused call one for every try. What the profile
	 * missed stays readable in @missed. A miss that has no bit there is
	 * logged every time.
	 *
	 * The kernel takes *log for the errno action only. It logs
	 * SECCOMP_RET_LOG whatever *log says, so in log mode a repeat is
	 * returned as allowed, which there it is. A kill is always logged.
	 */
	*log = !seen;
	if (seen && set->mode == SECEX_MODE_LOG)
		return SECCOMP_RET_ALLOW;
	return secex_mode_action[set->mode];
}

/*
 * The child already has a copy of the parent's state. It only needs its own
 * module reference, which cannot fail while the parent holds one. Runs under
 * the parent's siglock, so nothing here may sleep.
 */
static void secex_fork(struct task_struct *child)
{
	__module_get(THIS_MODULE);
	atomic_inc(&secex_tagged);
}

static void secex_release(struct task_struct *tsk)
{
	atomic_dec(&secex_tagged);
	module_put(THIS_MODULE);
}

static const struct secex_ops secex_filter_ops = {
	.check		= secex_check,
	.fork		= secex_fork,
	.release	= secex_release,
};

int secex_filter_register(void)
{
	return secex_register_ops(&secex_filter_ops);
}

void secex_filter_unregister(void)
{
	secex_unregister_ops(&secex_filter_ops);
}
