dnl SPDX-License-Identifier: MIT
dnl config.m4 for php_secex, built the usual way:
dnl   phpize && ./configure --enable-php_secex && make

PHP_ARG_ENABLE([php_secex],
  [whether to enable the secex probes],
  [AS_HELP_STRING([--enable-php_secex],
    [Enable the USDT probes of the secex syscall filter])],
  [no])

if test "$PHP_PHP_SECEX" != "no"; then
  AC_CHECK_HEADER([sys/sdt.h], [],
    [AC_MSG_ERROR([php_secex needs <sys/sdt.h>, from systemtap-sdt-dev])])
  PHP_NEW_EXTENSION([php_secex], [php_secex.c], [$ext_shared])
fi
