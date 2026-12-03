/* SPDX-License-Identifier: MIT */
/*
 * secex-load internals.
 *
 * The loader runs once, as root. It reads a policy file, finds the USDT probe
 * sites the policy names in the probed file, builds one bundle and installs
 * it through /dev/secex (layout and ioctls in ../kernel/uapi/secex_uapi.h).
 * Then it exits: the module owns the probes from there on.
 */
#ifndef SECEX_LOADER_H
#define SECEX_LOADER_H

#include <stddef.h>

#include "secex_uapi.h"

/* Print "secex-load: <message>" and exit with status 1. */
void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));

/*
 * usdt.c: the USDT probe sites of an ELF file
 */

/* One site, as its note in .note.stapsdt describes it. */
struct usdt_site {
	const char *provider;	/* these three point into the mapped file */
	const char *name;
	const char *args;	/* e.g. "8@%rdi -4@-20(%rbp)" */
	__u64 offset;		/* file offset of the site's nop */
	__u64 sem_offset;	/* file offset of its semaphore, or 0 */
};

struct usdt_file {
	const char *path;
	const unsigned char *map;
	size_t size;
	struct usdt_site *sites;
	size_t nr_sites;
};

void usdt_read(const char *path, struct usdt_file *f);
void usdt_arg(const struct usdt_site *site, unsigned int n,
	      struct secex_arg *arg, char *spec, size_t spec_size);

/*
 * policy.c: the policy file
 */

/* "on <event> <provider>:<name> [arg <n>]" */
struct policy_event {
	__u32 event;		/* enum secex_event */
	char *provider;
	char *name;
	unsigned int arg;	/* which USDT argument is the script, 0 = none */
};

struct policy_profile {
	char *name;
	__u8 allow[SECEX_PROFILE_BYTES];
};

/* "entry SCRIPT NAME" */
struct policy_entry {
	__u64 script;		/* the script's hash */
	__u16 profile;
	char *label;		/* the script as the policy wrote it */
};

struct policy {
	__u32 mode;		/* enum secex_mode */
	char *probed_file;	/* NULL without probes */
	struct policy_event *events;
	size_t nr_events;
	struct policy_profile *profiles;	/* a profile's id is its index */
	size_t nr_profiles;
	__u8 base[SECEX_PROFILE_BYTES];		/* "base": already in the profiles */
	size_t nr_based;			/* how many profiles it went into */
	__u16 idle;
	__u16 dflt;
	__u16 deny;				/* the default profile if not named */
	__u16 no_trans;				/* enum secex_no_trans */
	struct policy_entry *entries;		/* sorted by script */
	size_t nr_entries;
	struct secex_trans_desc *trans;		/* sorted by (from, script) */
	size_t nr_trans;
};

void policy_read(const char *path, struct policy *p);
const char *syscall_name(unsigned int nr);

/* sha256.c: the number that names a script */
__u64 script_hash(const char *path);

extern const char *const mode_names[];	/* by enum secex_mode */
extern const char *const event_names[];	/* by enum secex_event */
extern const char *const no_trans_names[];	/* by enum secex_no_trans */

#endif /* SECEX_LOADER_H */
