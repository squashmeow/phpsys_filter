# secex: a contextual, state-sensitive system call filter for PHP

secex makes the Linux kernel check every system call of a PHP worker against
a short list of allowed calls, called a profile. Which profile applies
depends on what the worker is doing at that moment:

- **Request-Aware.** One profile per requested script. While a worker serves
  a request for `wp-login.php`, it may make only the system calls that
  `wp-login.php` needs.
- **Script-Aware.** One profile per PHP file. The worker moves to another
  profile when the top-level code of a file starts, and back when it ends.

A system call that is not in the current profile is logged, refused with
`EPERM`, or kills the worker. The policy says which.

The name is short for **sec**comp **ex**tension. Seccomp is the system call
filter that Linux already has. A seccomp filter is fixed once a process has
installed it: it can be made stricter, but it cannot follow what the process
is doing. secex extends seccomp with exactly that. It hooks into seccomp's
check, and the list of allowed calls changes as the worker moves from one
request or script to the next.

This is the revamped implementation, for Linux 6.12, of the kernel
enforcement in

> Yunsen Lei and Craig A. Shue. *Making (Only) the Right Calls: Preventing
> Remote Code Execution Attacks in PHP Applications with Contextual,
> State-Sensitive System Call Filtering.* DIMVA 2025.

This repository holds only the kernel enforcement part and the profile
loader.

## The pieces

| Folder | What it is |
|---|---|
| `kernel/patches/` | One patch for Linux 6.12.119. It adds a hook to seccomp, through which a module sees every system call of a PHP worker. |
| `kernel/module/` | `secex.ko`, the module behind the hook. It holds the installed policy, follows each worker through its requests and scripts, and decides each system call. |
| `kernel/uapi/` | The header that describes the control device `/dev/secex`. The module and the loader share it. |
| `php_secex/` | A PHP 7.4 extension. It traps a worker into the kernel when a request starts or ends and when a PHP file is entered or left, so that the module knows which profile applies. |
| `loader/` | `secex-load`. It reads a policy file and installs it into the module. With `record-policy.sh` it also records a policy from a running application. |

## How to use it

The steps, in order. The README of each folder has the commands.

1. Build a Linux 6.12.119 kernel with the patch and boot it. Then build
   `secex.ko` and load it. See `kernel/README.md`.
2. Build `php_secex` for the PHP 7.4 that php-fpm runs, and load it there.
   See `php_secex/README.md`.
3. Build `secex-load`. See `loader/README.md`.
4. Get a policy file: write one, or record one from the running
   application. `loader/README.md` explains both.
5. Install the policy with `secex-load`, then start or restart php-fpm.
   From its first request on, every worker is filtered.

The module takes one policy per load, and a recording installs a policy of
its own. So after a recording, and whenever the policy changes: stop
php-fpm, reload the module (`rmmod secex`, then `insmod` again), install the
new policy and start php-fpm.

## Limits

- x86-64 only. Tested with Linux 6.12.119 in Ubuntu 22.04 virtual machines
  and PHP 7.4.33 under php-fpm, with WordPress as the application.
- PHP 7.4 only. Ubuntu 22.04 ships PHP 8.1. PHP 7.4 for it is built from
  source, or comes as the packages `php7.4-fpm` and `php7.4-dev` from the
  archive at https://packages.sury.org/php/. That archive was the
  `ondrej/php` PPA before, which is frozen now.
- A recorded policy allows what the application did during the recording
  and nothing else. What the recording did not see is refused later.

## Licence

The user-space code, `loader/` and `php_secex/`, is MIT: see `LICENSE`. The
kernel side, `kernel/patches/` and `kernel/module/`, is GPL-2.0, as kernel
code is: see `kernel/COPYING`. The header they share with user space,
`kernel/uapi/secex_uapi.h`, is GPL-2.0 WITH Linux-syscall-note, so that a
program under another licence may include it. Every source file says which
in its SPDX line.
