// SPDX-License-Identifier: GPL-2.0
/*
 * secex: the per-task state machine.
 *
 * The state is current->seccomp.secex: the current profile and a stack of
 * profiles to return to. Only the task itself moves it, from a probe hit in
 * its own context, and only between profiles of the frozen set.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitops.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/signal.h>

#include "secex.h"

/*
 * Tag current and start it in @profile. The tag lasts until the task exits.
 *
 * The task also gets no_new_privs, as a task must have before it may give
 * itself a seccomp filter, and for the same reason: a program that execve
 * would hand more privileges than its caller, a setuid one, must not be run
 * under a filter its caller is behind, where a refused syscall can make it
 * misbehave with those privileges. The flag is inherited on fork and stays
 * on across execve, like the tag.
 */
int secex_task_tag(struct secex_set *set, u16 profile)
{
	if (current->seccomp.secex.set)
		return -EBUSY;
	if (profile >= set->nr_profiles)
		return -EINVAL;
	if (!try_module_get(THIS_MODULE))
		return -ENODEV;

	atomic_inc(&secex_tagged);
	task_set_no_new_privs(current);
	secex_tag_current(set, profile);
	return 0;
}

/*
 * Does the set know @script, entered from profile @from? It does when a
 * transition leads to the script from there, or the entry table has it. An
 * enter whose argument could not be read (@script is NULL) names no script.
 */
static bool secex_script_known(const struct secex_set *set, u16 from,
			       const u64 *script)
{
	return script && (secex_set_transition(set, from, *script) >= 0 ||
			  secex_set_own(set, *script) >= 0);
}

/*
 * Current, in profile @from, is about to run a script the set does not
 * know. Such a script does not run, in errno and kill mode.
 *
 * This is a probe hit in current's own context, so SIGKILL is pending
 * before the task is back in user mode: the process ends on the probe
 * site's nop, and no instruction of the script is ever reached. A script
 * that never starts makes no syscall and registers nothing that other code
 * would run for it later, which a script held to a profile still could,
 * however little the profile allows. SIGKILL and not SIGSYS, which a
 * process could handle and which would leave a core dump for every try.
 *
 * Every kill gets a line, as far as the log's rate limit lets it: the
 * script's number is what says which file it was.
 */
static void secex_kill_unknown(u16 from, const u64 *script)
{
	pr_notice_ratelimited("script %#llx is not in the policy: pid %d (%s) is killed on entering it from profile %u\n",
			      script ? *script : 0, task_pid_nr(current),
			      current->comm, from);
	force_sig(SIGKILL);
}

/*
 * Current, in profile @from, enters a script for which the set has no
 * transition. @script is NULL when the site's argument could not be read.
 * Returns the profile to run the script in.
 *
 * The pair is recorded once, like a missed syscall: by the profile the task
 * is in and the script's own profile, which names the script as far as the
 * policy knows it; a script it does not know counts under the default
 * profile. A recording run takes the enter as it comes and goes to that
 * profile. An enforcing one tells two cases apart. A script that has an
 * entry is one the policy knows and has not seen entered from here: it gets
 * the deny profile, until it returns; or, if the policy says to follow, its
 * own profile, so that the script is held to what it was recorded doing but
 * may be entered from anywhere. A script that has no entry is one the policy
 * does not know: the process is killed here, and the profile returned is
 * never used. The pair is recorded in either case.
 */
static u16 secex_no_transition(struct secex_set *set, u16 from,
			       const u64 *script)
{
	int entry = script ? secex_set_own(set, *script) : -ENOENT;
	u16 own = entry < 0 ? set->dflt : entry;
	unsigned long bit = secex_set_no_trans(set, from, own);

	atomic64_inc(&secex_no_trans);

	if (set->mode == SECEX_MODE_LOG) {
		if (!test_bit(bit, set->no_trans))
			set_bit(bit, set->no_trans);
		return own;
	}

	if (entry < 0) {
		if (!test_bit(bit, set->no_trans))
			set_bit(bit, set->no_trans);
		secex_kill_unknown(from, script);
		return set->deny;
	}

	/* The first time is worth a line: the policy did not have this. */
	if (!test_bit(bit, set->no_trans) &&
	    !test_and_set_bit(bit, set->no_trans))
		pr_notice("no transition from profile %u for script %#llx (profile %u): pid %d runs it in %s profile\n",
			  from, *script, own, task_pid_nr(current),
			  set->follow ? "its own" : "the deny");
	return set->follow ? own : set->deny;
}

/*
 * A probe site was hit by current. @arg is the event's integer argument, or
 * NULL when the site's argument could not be read.
 */
void secex_task_event(struct secex_set *set, u32 event, const u64 *arg)
{
	struct secex_task *st = &current->seccomp.secex;
	int to;

	switch (event) {
	case SECEX_EV_REQUEST_START:
		/* A worker is tagged by its own first request. */
		if (!st->set && secex_task_tag(set, set->idle))
			return;
		/*
		 * A script that cannot be read is treated like one without a
		 * profile of its own, so the request is never left unchecked.
		 */
		st->cur = arg ? secex_set_entry(set, *arg) : set->dflt;
		st->depth = 0;
		break;

	case SECEX_EV_REQUEST_END:
		if (!st->set)
			return;
		/* Also unwinds scopes that exit(), die() or a fatal error left open. */
		st->cur = set->idle;
		st->depth = 0;
		break;

	case SECEX_EV_SCRIPT_ENTER:
		if (!st->set)
			return;
		/*
		 * Deeper than the stack: count, and stay. A script that nests
		 * to get here gains nothing, it keeps the profile it had
		 * already reached, and the exits find their way back by the
		 * count. A count that cannot go higher stays where it is, and
		 * with it the profile, until the request is over: an exit
		 * must never pop a profile the task is still nested above.
		 *
		 * Depth is no way around the kill of an unknown script. The
		 * script is looked up for that alone, from the profile the
		 * task stays in.
		 */
		if (st->depth >= SECEX_STACK_MAX) {
			if (st->depth < U16_MAX)
				st->depth++;
			atomic64_inc(&secex_deep_enters);
			if (set->mode != SECEX_MODE_LOG &&
			    !secex_script_known(set, st->cur, arg))
				secex_kill_unknown(st->cur, arg);
			return;
		}

		to = arg ? secex_set_transition(set, st->cur, *arg) : -ENOENT;
		if (to < 0)
			to = secex_no_transition(set, st->cur, arg);
		st->stack[st->depth++] = st->cur;
		st->cur = to;
		break;

	case SECEX_EV_SCRIPT_EXIT:
		/* An exit with no script open has nothing to go back to. */
		if (!st->set || !st->depth || st->depth == U16_MAX)
			return;
		if (--st->depth < SECEX_STACK_MAX)
			st->cur = st->stack[st->depth];
		break;
	}
}
