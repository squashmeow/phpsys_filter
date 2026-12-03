# php_secex

A PHP 7.4 extension for php-fpm. It traps a PHP worker into the kernel at
every request and script transition: when a request starts or ends, and when
a PHP file is entered or left. This gives the kernel module visibility of
the worker's context, which script the request is for and which file is
running, so that it can apply the profile for that context.

The trap points are four USDT probes. A probe is a marked place in the
extension's code, a single `nop` instruction. When a policy is installed,
the loader gives the module the places of the probes the policy names, and
the module puts a breakpoint on each (a uprobe). From then on a worker that
runs through one traps into the kernel, and the module switches its profile
there, before the worker goes on. The extension adds no PHP functions and
makes no call into the kernel. Without `secex.ko` and an installed policy
there is no breakpoint, and a worker runs over the `nop`s.

## The probes

| Probe | A worker traps on it | Argument |
|---|---|---|
| `secex:request__startup` | when a request starts, before any PHP code of the request runs. | The id of the requested script. |
| `secex:request__shutdown` | when the request is over. | None. |
| `secex:script__enter` | when the top-level code of another PHP file starts, for example at an `include`. | The id of that file. |
| `secex:script__exit` | when that code is over, however it ends. | None. |

The id of a script is a 64-bit number: the first 8 bytes of the SHA-256 of
the script's absolute path, with symbolic links resolved. It names the path,
not what is in the file. A policy names a script by its path, and the loader
makes the same id from it. `secex-load -H PATH` prints the id of a path.

The two request probes are always on, and a Request-Aware policy needs only
them. The two script probes are for a Script-Aware policy. A worker runs
through them only when `php.ini` has this line:

```
php_secex.script_events = 1
```

PHP reads it once, when it starts. The setting is off by default because it
has a cost: with it on, every call of a PHP function passes through the
extension. On a WordPress front page that took about 2% of the request's
time, and under a Script-Aware policy the two traps of every included file
took another 3%.

## What counts as a script

Only the top-level code of a file is a script. In detail:

- A function is not a script. It runs in the profile of the file whose
  top-level code called it, not of the file that defines it.
- There is no `script__enter` trap for the requested script:
  `request__startup` named it already.
- `php.ini` can name a file that PHP runs before the requested script on
  every request (the setting `auto_prepend_file`). That file counts like an
  included file: the worker traps on `script__enter` when it starts, so a
  Script-Aware policy needs an `entry` line for it.
- An `include_once` or `require_once` of a file that is already included
  runs nothing, so there is no trap.
- Code run by `eval` has no file. Its id is `1`. The same goes for
  `create_function()` and for a string given to `assert()`.
- `exit()`, `die()` and a fatal error end every open file at once. The
  worker still traps on `script__exit` once for each of them. What runs
  after that, shutdown functions and destructors, runs in the profile of the
  requested script.

## Build

Build it with the `phpize` and `php-config` of the PHP 7.4 that will load
it. In this example that PHP is installed in `/opt/php74`:

```
php=/opt/php74
$php/bin/phpize
./configure --enable-php_secex --with-php-config=$php/bin/php-config
make
sudo make install
```

The build needs `autoconf` and the header `sys/sdt.h`. On Debian and Ubuntu
that is `sudo apt-get install autoconf systemtap-sdt-dev`. `phpize` prints
warnings about obsolete macros. They come from PHP 7.4's own files and do no
harm. `make` writes `modules/php_secex.so`, and `make install` copies it
into PHP's extension directory. `$php/bin/php-config --extension-dir` prints
that directory.

Then add this line to `php.ini` and restart php-fpm:

```
extension=php_secex.so
```

With PHP 7.4 from the packages `php7.4-fpm` and `php7.4-dev`, the names
differ. The two programs are `phpize7.4` and `php-config7.4`, `make install`
puts the file into `/usr/lib/php/20190902`, and the service is `php7.4-fpm`.
The `extension=` line goes into `/etc/php/7.4/mods-available/php_secex.ini`,
and `sudo phpenmod -v 7.4 -s fpm php_secex` turns it on. This was checked as
far as building and loading `php_secex`, with the packages of the
`ondrej/php` PPA. The runs for this release used a PHP built from source.

To check the installed file, list its probes. It prints one line for each
place a probe is at: the four names from the table above, and
`secex:script__exit` twice, because that probe is at two places:

```
secex-load -l "$($php/bin/php-config --extension-dir)/php_secex.so"
```

## In a policy

A policy names the installed file and says which probe marks which event:

```
probes /opt/php74/lib/php/extensions/no-debug-non-zts-20190902/php_secex.so
on request_start secex:request__startup arg 1
on request_end   secex:request__shutdown
on script_enter  secex:script__enter arg 1
on script_exit   secex:script__exit
```

The path after `probes` is where `make install` put `php_secex.so`; this
one goes with the build example above. `arg 1` says that the probe's first
argument is the script's id. The last two lines belong in a Script-Aware
policy only.

## Limits

- php-fpm only. When PHP runs in any other way, the extension loads but no
  probe is ever reached, so nothing traps. The command-line `php` is
  therefore never filtered: a `wp` command or a cron script runs unfiltered,
  also while a policy is installed. `php --ri php_secex` then prints
  `secex probes => off: not php-fpm`.
- PHP 7.4 only, and only a non-thread-safe build, which is the usual one.
- The `request__startup` trap comes after php-fpm has read the request and
  resolved the path of the requested script. A worker does that work in the
  idle profile, so the idle profile has to allow it. Resolving the path
  looks each part of it up on disk (`newfstatat`), at least on a worker's
  first request for a script.

## Licence

MIT, see `LICENSE`.
