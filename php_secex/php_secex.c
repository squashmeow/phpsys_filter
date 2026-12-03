/* SPDX-License-Identifier: MIT */
/*
 * Copyright (c) 2026 Yunsen Lei
 *
 * php_secex: tells the secex kernel module where a PHP worker is.
 *
 * The extension has four USDT probes and no PHP-visible functions:
 *
 *   secex:request__startup(u64 script)   a request starts; script names the
 *                                        entry script
 *   secex:request__shutdown()            the request is over
 *   secex:script__enter(u64 script)      the top-level code of another file
 *                                        starts: an include, or a file PHP
 *                                        runs by itself; or eval'd code
 *   secex:script__exit()                 that code is over
 *
 * secex-load puts a uprobe on each (a policy says "on request_start
 * secex:request__startup arg 1"), and the module moves the worker between
 * syscall profiles when they are hit. Nothing here talks to the kernel: a
 * probe is one nop, and without the module it does nothing.
 *
 * The two script probes are reached only with php_secex.script_events = 1,
 * because they need zend_execute_ex replaced, and from then on every call of
 * a PHP function goes through the replacement.
 *
 * All of it is for php-fpm workers. Under any other SAPI, the command-line
 * PHP for one, the extension loads and stays silent: no probe site is
 * reached, so a "php" or "wp" command is never tagged.
 *
 * The script is passed as a number so that the kernel never reads a string
 * from the worker: the SHA-256 of the script's path, of which the first 8
 * bytes are read as a big-endian number. The path is the absolute one with
 * symbolic links resolved, as PHP itself resolves the script it runs. The
 * loader computes the same number from the path in a policy's "entry" line.
 */
#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include <stdint.h>
#include <sys/sdt.h>

#include "php.h"
#include "php_ini.h"
#include "SAPI.h"
#include "ext/hash/php_hash.h"
#include "ext/hash/php_hash_sha.h"
#include "ext/standard/info.h"

#ifdef ZTS
# error "php_secex supports non-thread-safe PHP only: one request per process"
#endif

#define PHP_SECEX_VERSION	"0.2"

/*
 * Resolved path -> script hash, for as long as the process lives. A worker
 * sees the same scripts over and over. The table stops growing at
 * SECEX_CACHE_MAX: requests can name any path, also ones that do not exist.
 */
#define SECEX_CACHE_MAX		16384

/*
 * The number for code that has no file, which is eval'd code. The module's
 * interface calls it SECEX_SCRIPT_EVAL; no path is expected to hash to it.
 */
#define SECEX_SCRIPT_EVAL	1

static HashTable secex_hashes;

/* The entry script of the request being served. */
static uint64_t secex_entry;

/* Set under php-fpm only: the probes are for its workers. */
static zend_bool secex_reports;

/* What zend_execute_ex was before the hook, or NULL when it is not hooked. */
static void (*secex_orig_execute_ex)(zend_execute_data *execute_data);

static uint64_t secex_sha256_64(const char *path, size_t len)
{
	unsigned char digest[32];
	PHP_SHA256_CTX ctx;
	uint64_t hash = 0;
	int i;

	PHP_SHA256Init(&ctx);
	PHP_SHA256Update(&ctx, (const unsigned char *)path, len);
	PHP_SHA256Final(digest, &ctx);

	for (i = 0; i < 8; i++)
		hash = hash << 8 | digest[i];
	return hash;
}

/* The number that names the resolved path @path. */
static uint64_t secex_path_hash(const char *path, size_t len)
{
	zval *cached, value;
	uint64_t hash;

	cached = zend_hash_str_find(&secex_hashes, path, len);
	if (cached)
		return (uint64_t)Z_LVAL_P(cached);

	hash = secex_sha256_64(path, len);
	if (zend_hash_num_elements(&secex_hashes) < SECEX_CACHE_MAX) {
		ZVAL_LONG(&value, (zend_long)hash);
		/* The table outlives the request: it gets its own copy of the key. */
		zend_hash_str_add(&secex_hashes, path, len, &value);
	}
	return hash;
}

/* The number that names @path, or 0 when the request has no script. */
static uint64_t secex_script_hash(const char *path)
{
	char resolved[MAXPATHLEN];

	/* What PHP does to the script's name before it runs it. */
	if (!path || !expand_filepath(path, resolved))
		return 0;
	return secex_path_hash(resolved, strlen(resolved));
}

/*
 * The number that names the code of a frame. A file's op_array carries the
 * path the file was opened by, which PHP made the same way: absolute, with
 * symbolic links resolved. Eval'd code has no file.
 */
static uint64_t secex_code_hash(const zend_op_array *op_array)
{
	zend_string *path = op_array->filename;
	zval *cached;

	if (op_array->type == ZEND_EVAL_CODE || !path)
		return SECEX_SCRIPT_EVAL;

	/* The string has its own hash, so this is the cheap way in. */
	cached = zend_hash_find(&secex_hashes, path);
	if (cached)
		return (uint64_t)Z_LVAL_P(cached);
	return secex_path_hash(ZSTR_VAL(path), ZSTR_LEN(path));
}

/*
 * Script-Aware: zend_execute_ex runs every frame of PHP code once it is
 * replaced. A frame of file-scope code, the top-level code of a file or
 * eval'd code, has ZEND_CALL_CODE in its call info; a function does not,
 * and goes straight on.
 *
 * The entry script's own frame is not reported: the request start already
 * named it. Every other frame of file-scope code reports its enter and its
 * exit, whichever way it is left. An exception returns through here.
 * exit(), die() and a fatal error do not: they longjmp to the innermost
 * zend_try, so each such frame is one, fires the exit, and passes the jump
 * on. The kernel's stack of open scripts so follows PHP's, and the code
 * that still runs after an exit(), shutdown functions and destructors, runs
 * where the entry script does.
 */
static void secex_execute_ex(zend_execute_data *execute_data)
{
	uint64_t script;

	if (EXPECTED(!(ZEND_CALL_INFO(execute_data) & ZEND_CALL_CODE))) {
		secex_orig_execute_ex(execute_data);
		return;
	}

	script = secex_code_hash(&execute_data->func->op_array);
	if (!execute_data->prev_execute_data && script == secex_entry) {
		secex_orig_execute_ex(execute_data);
		return;
	}

	DTRACE_PROBE1(secex, script__enter, script);
	zend_try {
		secex_orig_execute_ex(execute_data);
	} zend_catch {
		DTRACE_PROBE(secex, script__exit);
		zend_bailout();
	} zend_end_try();
	DTRACE_PROBE(secex, script__exit);
}

PHP_INI_BEGIN()
	PHP_INI_ENTRY("php_secex.script_events", "0", PHP_INI_SYSTEM, NULL)
PHP_INI_END()

static PHP_MINIT_FUNCTION(php_secex)
{
	REGISTER_INI_ENTRIES();
	zend_hash_init(&secex_hashes, 16, NULL, NULL, 1);

	/*
	 * A probe hit tags the process for good. A command run from a shell
	 * loads the same extension, and must not end up filtered by a policy
	 * that was recorded for web requests.
	 */
	secex_reports = !strcmp(sapi_module.name, "fpm-fcgi");

	if (secex_reports && INI_BOOL("php_secex.script_events")) {
		secex_orig_execute_ex = zend_execute_ex;
		zend_execute_ex = secex_execute_ex;
	}
	return SUCCESS;
}

static PHP_MSHUTDOWN_FUNCTION(php_secex)
{
	if (secex_orig_execute_ex)
		zend_execute_ex = secex_orig_execute_ex;
	zend_hash_destroy(&secex_hashes);
	UNREGISTER_INI_ENTRIES();
	return SUCCESS;
}

/*
 * Request start. No PHP code of the request has run yet. Resolving the
 * script's path may stat it, and that happens before the probe: in the
 * profile the worker was in between requests.
 */
static PHP_RINIT_FUNCTION(php_secex)
{
	uint64_t script;

	if (!secex_reports)
		return SUCCESS;

	script = secex_script_hash(SG(request_info).path_translated);
	secex_entry = script;
	DTRACE_PROBE1(secex, request__startup, script);
	return SUCCESS;
}

/*
 * Request end, from the post-deactivate hook and not from RSHUTDOWN. This
 * module is loaded last, so its RSHUTDOWN would run first, and the others'
 * still follow: the session module's writes the session, through a save
 * handler that may be written in PHP. Here the executor is shut down and no
 * PHP code can run any more.
 */
static ZEND_MODULE_POST_ZEND_DEACTIVATE_D(php_secex)
{
	if (secex_reports)
		DTRACE_PROBE(secex, request__shutdown);
	return SUCCESS;
}

static PHP_MINFO_FUNCTION(php_secex)
{
	php_info_print_table_start();
	php_info_print_table_row(2, "secex probes",
				 secex_reports ? "enabled" : "off: not php-fpm");
	php_info_print_table_row(2, "script events",
				 secex_orig_execute_ex ? "on" : "off");
	php_info_print_table_row(2, "version", PHP_SECEX_VERSION);
	php_info_print_table_end();
	DISPLAY_INI_ENTRIES();
}

zend_module_entry php_secex_module_entry = {
	STANDARD_MODULE_HEADER,
	"php_secex",
	NULL,				/* no PHP functions */
	PHP_MINIT(php_secex),
	PHP_MSHUTDOWN(php_secex),
	PHP_RINIT(php_secex),
	NULL,				/* no RSHUTDOWN, see above */
	PHP_MINFO(php_secex),
	PHP_SECEX_VERSION,
	NO_MODULE_GLOBALS,
	ZEND_MODULE_POST_ZEND_DEACTIVATE_N(php_secex),
	STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_PHP_SECEX
ZEND_GET_MODULE(php_secex)
#endif
