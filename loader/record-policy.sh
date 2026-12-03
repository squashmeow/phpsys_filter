#!/bin/sh
# SPDX-License-Identifier: MIT
# Print the policy for a recording run on php_secex: log mode, and every
# profile empty, so that all a worker does is a miss and gets recorded.
#
#   record-policy.sh [-s] PHP_SECEX_SO DIR... > record.policy
#
# PHP_SECEX_SO is the extension as the workers load it, DIR a directory of
# PHP scripts, such as the document root. Every *.php file under a DIR gets a
# profile of its own, named by its path, and an "entry" line: what a request
# does is then recorded against its entry script. Between requests a worker
# is in "idle", and a request for any other script is in "other".
#
# With -s the policy is Script-Aware: it also names the two script probes,
# which php_secex reaches with php_secex.script_events = 1. What a request
# does is then recorded against the script whose top-level code is running,
# and "secex-load -m" also prints every transition from one script to
# another that it saw. Once the policy enforces, a script that is entered
# without a transition gets "deny", which is the base set and nothing else.
# Eval'd code is script 1 and gets the profile "eval". A script that is not
# among the files below, one that was put there after this policy was
# written, does not run at all: the worker that enters it is killed.
#
# The policy also has "base" lines. While every profile is empty they do
# nothing, so the recording is complete. In the enforcing policy they give
# every profile that recorded anything the calls a recording cannot be
# trusted to find, because they depend on the worker's state.
#
# A recording, from the policy to the policy that enforces it:
#
#   secex-load record.policy                 (then start or restart php-fpm)
#   ... the workload ...
#   secex-load -m record.policy > recorded   (after stopping php-fpm, so that
#                                             the way out is recorded too)
#   sed 's/^mode log$/mode errno/' record.policy | cat - recorded > enforce.policy
#
# Paths are written as the worker sees them, with symbolic links resolved,
# which is what php_secex hashes: run this where the workers run, and for a
# chrooted pool inside the chroot.
set -eu

scripts=
if [ "${1:-}" = -s ]; then
	scripts=1
	shift
fi
if [ $# -lt 2 ]; then
	echo "usage: record-policy.sh [-s] PHP_SECEX_SO DIR..." >&2
	exit 2
fi
probes=$(realpath "$1")
shift

cat <<EOF
# Recording policy, written by record-policy.sh: every profile is empty.

mode log

probes $probes
on request_start secex:request__startup arg 1
on request_end   secex:request__shutdown
EOF
if [ -n "$scripts" ]; then
	cat <<EOF
on script_enter  secex:script__enter arg 1
on script_exit   secex:script__exit
EOF
fi
cat <<EOF

profile idle
profile other
idle    idle
default other
EOF
if [ -n "$scripts" ]; then
	cat <<EOF

# A script that is entered without a transition, once this policy enforces,
# gets "deny": it lists nothing, and as the deny profile it gets the base
# set. With "transitions follow" a script that has an entry below gets its
# own profile instead, wherever it is entered from, and "secex-load -m"
# prints the transition that was missing.
profile deny
deny    deny
transitions deny

# A script that has no "entry" line below was not among the files under the
# directories this policy was made from: it is new since, such as a file
# that was uploaded. Once this policy enforces, a worker that enters one is
# killed at that point, before the script's first instruction, and no line
# of a policy changes that. A script that runs, in however small a profile,
# can register a function (a hook, a shutdown function) that is called later
# from another script's profile; one that never starts cannot. After files
# are added on purpose, such as a new plugin, the policy has to be made
# again.

# Eval'd code has no file. php_secex reports it as script 1, and this entry
# is what makes it a script the policy knows.
profile eval
entry   1 eval
EOF
fi
cat <<EOF

# The base set, by one rule: (a) calls the runtime makes whatever the script,
# and (b) calls with no effect outside the process. A recording has these in
# some profiles and not in others, and which ones changes from run to run.
# Calls that reach files, the network, other processes or memory permissions
# are not base calls, and stay per profile.
#
# (a) Memory: whether an allocation becomes a syscall depends on what the
# worker already holds. brk must never be refused: it has no error return, so
# glibc takes the refusal for the new end of the heap and the process
# crashes. mmap and mprotect can also make memory executable, which a profile
# cannot tell apart from their ordinary use; they are here for (a) only.
base brk mmap munmap mremap mprotect madvise
# (a) A worker that is told to leave has to be able to.
base exit_group
# (a) php-fpm's scoreboard spinlock yields when the lock is held, also
# between the request's start and end, so in any profile, by timing alone.
base sched_yield
# (b) Reached through common PHP functions, by whatever path a request takes:
# getpid seeds mt_rand, rand, shuffle and lcg_value; getrandom is random_int
# and random_bytes.
base getpid getrandom
# (a) and (b) glibc wakes the waiters of a lock inside the process. It does
# so once after code that a process sets up one time only, such as the
# resolver behind gethostbyname(), whoever gets there first. It must never
# be refused: glibc takes an error it does not expect from futex for a bug
# in the program and aborts. A profile cannot tell a futex in shared memory,
# which reaches another process, from this ordinary use.
base futex

# One profile per script, named by the script's path.
EOF

for dir; do
	find "$(realpath "$dir")" -type f -name '*.php'
done | sort -u | while IFS= read -r script; do
	case $script in
	*[[:space:]#]*)
		echo "record-policy.sh: skipped, a policy cannot name it: $script" >&2
		continue
		;;
	esac
	printf 'profile %s\nentry   %s %s\n' "$script" "$script" "$script"
done
