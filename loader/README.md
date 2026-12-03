# secex-load

The loader. It reads a policy file, finds the USDT probe sites the policy
names, and installs the policy into the module through `/dev/secex`, once.
Then it exits: the module owns the probes from there on, and every worker
tags itself at its first request.

| Command | What it does |
|---|---|
| `secex-load POLICY` | Installs the policy file `POLICY` into the module. Needs root and a loaded `secex.ko`. |
| `secex-load -n POLICY` | Checks `POLICY` and prints what would be installed. Installs nothing. |
| `secex-load -s` | Prints the module's status: whether a policy is installed, its mode, the number of tagged workers, and the counts of system calls outside a profile and of script enters without a transition. |
| `secex-load -m POLICY` | Prints what the module recorded since `POLICY` was installed, as policy lines: the system calls each profile lacked, and the script enters that had no transition. This is how a recording is read back. |
| `secex-load -l FILE` | Lists the USDT probe sites in `FILE`, such as `php_secex.so`. |
| `secex-load -H PATH` | Prints the id of the script at `PATH`. See "Script ids" below. |

`-n`, `-l` and `-H` do not touch the module and need no root. The other
three need root.

## Build

```
make               # secex-load
make STATIC=1      # a static binary
```

`make` builds `secex-load`, and `record-policy.sh` is a script in this
folder. The commands below call both by name. For that, install them once:

```
sudo install -m 0755 secex-load record-policy.sh /usr/local/sbin/
```

## Policy file

A policy file is plain text, one statement per line. `#` starts a comment.
It says three things:

1. what happens to a system call that is not allowed, and which probes
   mark the moments at which a worker's context changes;
2. which system calls each profile allows;
3. which profile a worker is in at each moment.

### The mode and the probes

| Statement | Meaning |
|---|---|
| `mode log\|errno\|kill` | What happens to a system call that the current profile does not list. `log`: it runs and is recorded. `errno`: it is refused with `EPERM`. `kill`: the worker is killed. |
| `probes FILE` | The file that holds the probes: the installed `php_secex.so`, with its full path. |
| `on EVENT PROVIDER:PROBE [arg N]` | Which USDT probe marks which event. `EVENT` is `request_start`, `request_end`, `script_enter` or `script_exit`. `arg N` says which of the probe's arguments is the script (counted from 1); without it the event carries no script. |

### Profiles

A profile is a list of system calls with a name. You choose the name, and
the other statements use it to refer to the profile.

```
profile waiting read write close poll accept
profile login   read close openat fstat mmap
profile nothing
```

This makes three profiles, called `waiting`, `login` and `nothing`.
`nothing` lists no system call, so a worker in it is allowed none. Only a
`profile` line makes a profile: every other statement must name one that a
`profile` line made. The order of the lines does not matter.

A system call is written as its name or its number. `*` stands for all of
them, and `-read` takes `read` out again. A second `profile` line with the
same name adds to that profile.

### Which profile a worker is in

A worker is in exactly one profile at any moment. Three statements say
which:

| Statement | The worker is in `PROFILE` |
|---|---|
| `idle PROFILE` | between two requests. |
| `entry SCRIPT PROFILE` | while it serves a request for `SCRIPT`. |
| `default PROFILE` | while it serves a request for a script that has no `entry` line. |

Every policy needs an `idle` and a `default` line. `SCRIPT` is the script's
absolute path with symbolic links resolved, as the PHP worker sees it.

A complete Request-Aware policy:

```
mode errno
probes /opt/php74/lib/php/extensions/no-debug-non-zts-20190902/php_secex.so
on request_start secex:request__startup arg 1
on request_end   secex:request__shutdown

profile waiting read write close poll accept
profile login   read close openat fstat mmap
profile nothing

idle    waiting
entry   /var/www/html/wp-login.php login
default nothing
```

Read it like this. A worker waits for a request in `waiting`. A request for
`wp-login.php` moves it to `login`, and the end of the request moves it back
to `waiting`. A request for any other script runs in `nothing`, so every
system call it makes is refused.

`record-policy.sh` (below) names its profiles `idle` and `other`, and one
per script by the script's path. Its policies therefore have lines such as
`idle idle` and `default other`.

### Script-Aware: a profile for each file

With the two script probes, a worker also changes profile inside one
request: when the top-level code of another PHP file starts, for example at
an `include`, and back when that code ends. Every file gets an `entry` line,
which now also says "the policy knows this file, and this is its profile".
Three more statements:

| Statement | Meaning |
|---|---|
| `transition FROM SCRIPT TO` | A worker that is in profile `FROM` and enters `SCRIPT` moves to profile `TO`. When `SCRIPT` ends, it is back in `FROM`. |
| `deny PROFILE` | The profile for a file that has an `entry` line but is entered from a profile with no `transition` line for it. Required with a `script_enter` probe. |
| `transitions follow` | Optional. Such a file then runs in its own profile, the one its `entry` line names, and not in the deny profile. The enter is still recorded and logged. |

So when a worker enters a file, one of three things happens:

1. A `transition` line matches the profile it is in and the file: it moves
   to that line's profile.
2. No line matches, but the file has an `entry` line: it moves to the deny
   profile, or with `transitions follow` to the file's own profile.
3. The file has neither: the policy does not know it. Under `mode errno` or
   `mode kill` the worker is killed before the file runs.

These lines, added to the policy above, make it Script-Aware. The two script
probes fire only with `php_secex.script_events = 1` in `php.ini`.

```
on script_enter secex:script__enter arg 1
on script_exit  secex:script__exit

profile index       read close openat
profile blog-header read mmap
profile denied

entry /var/www/html/index.php          index
entry /var/www/html/wp-blog-header.php blog-header
transition index /var/www/html/wp-blog-header.php blog-header
deny denied
```

A request for `index.php` starts in `index`. When `index.php` includes
`wp-blog-header.php`, the worker moves to `blog-header`, and back to `index`
when that file's code ends. Only a file's top-level code counts: a function
runs in the profile of the code that called it. Code run by `eval` has no
file and is written as script `1`.

### The base set

`base SYSCALL...` adds system calls to every profile that is in use: one
that lists a system call, one that a `transition` leads to, the deny
profile, and with `transitions follow` every file's own profile. A profile
that lists nothing and that nothing leads to stays empty.

Why it is needed: a profile holds what the recording saw, and a few system
calls do not depend on the script. PHP and the C library make them
depending on the worker's own state or on timing, so a recording catches
them in some profiles and misses them in others, differently on each run.
For example, whether an allocation becomes `brk` or `mmap` depends on how
much memory the worker already holds, and a worker calls `exit_group` only
when php-fpm retires it. A profile that lacks such a call fails later for
no visible reason, and some of these calls crash the worker when they are
refused. The base set names them once, for all profiles.

`record-policy.sh` writes these lines:

```
base brk mmap munmap mremap mprotect madvise   # memory allocation
base exit_group                                # a worker that ends
base sched_yield                               # php-fpm's lock between workers
base getpid getrandom                          # PHP's random functions
base futex                                     # a lock inside the C library
```

Only two kinds of call belong here: calls that the runtime makes whatever
the script, and calls with no effect outside the process. A call that
reaches files, the network or other processes stays in the profiles that
recorded it.

## Script ids

The kernel never sees a file path. It knows a script by a 64-bit id: the
first 8 bytes of the SHA-256 of the script's absolute path. `php_secex`
computes the id when the script runs, and the loader computes the same id
for every path in an `entry` or `transition` line. `secex-load -H` prints
the id of one path. It only hashes the text, so the file need not exist:

```
$ secex-load -H /var/www/html/index.php
0x68d6ea62efa67dbc
```

It is needed in two cases:

- To find which file the kernel log means. The log names a script by its
  id, for example `secex: script 0x... is not in the policy` when a worker
  is killed.
- To write a path that a policy line cannot hold, because it has a blank or
  a `#` in it. Such a path is written as its id: a `SCRIPT` that does not
  start with `/` is taken as the id itself.

## Recording a policy

In the paper, the profiles and the transitions come from a static analysis
of the PHP interpreter and of the application's scripts. That pipeline is
separate and is not connected to this code. Recording is here so that the
kernel enforcement can run on its own, without the pipeline: it makes a
working policy from a running application.

Recording is a stand-in, not the way profiles are meant to be built. A
recorded policy allows what the workload happened to do and nothing else, so
whatever the workload did not exercise is refused later. The loader does not
care how a policy was made: lines that come from a static analysis are
installed in the same way. The base set is still needed then, for the calls
the runtime makes by itself.

How a recording is made: `record-policy.sh` writes a policy in log mode with
one empty profile for every `*.php` file under the directories it is given.
Under it every system call runs and is recorded against the profile the
worker is in. `secex-load -m` prints the recording as policy lines, and
those lines added to the policy give the policy to enforce:

```
ext=/opt/php74/lib/php/extensions/no-debug-non-zts-20190902/php_secex.so
record-policy.sh $ext /var/www/html > record.policy
sudo secex-load record.policy            # then start or restart php-fpm
...                                      # the workload
                                         # stop php-fpm: its way out is recorded too
sudo secex-load -m record.policy > recorded
sed 's/^mode log$/mode errno/' record.policy | cat - recorded > enforce.policy
```

`ext` is the installed `php_secex.so`, and `/var/www/html` is where the
application's PHP files are. The module takes one policy per load, so the
module is reloaded before the policy to enforce is installed. php-fpm is
still stopped at this point:

```
sudo rmmod secex
sudo insmod /path/to/kernel/module/secex.ko
sudo secex-load enforce.policy           # then start php-fpm
```

The policy that `record-policy.sh` writes also has `base` lines.
`record-policy.sh -s` writes the policy for a Script-Aware recording, which
also records the transitions between scripts.

## Limits

- x86-64 ELF files only.
- At most 16 probe sites and 4096 profiles.
- A policy is installed once per module load. Changing it means stopping
  every tagged process, reloading the module and installing again.
