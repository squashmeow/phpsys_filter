// SPDX-License-Identifier: MIT
/*
 * secex-load: the policy file.
 *
 * One statement per line, words separated by blanks, '#' starts a comment:
 *
 *   mode log|errno|kill
 *   probes FILE                      the file that holds the probe sites
 *   on EVENT PROVIDER:NAME [arg N]   which USDT probe reports EVENT, and
 *                                    which of its arguments is the script
 *   profile NAME [SYSCALL...]        add to profile NAME; may be repeated
 *   base SYSCALL...                  add to every profile that is in use
 *   idle NAME                        the profile between two requests
 *   default NAME                     the profile of a script without an entry
 *   deny NAME                        the profile of a script that is entered
 *                                    without a transition
 *   transitions deny|follow          what such a script gets when the policy
 *                                    enforces, if it has an entry: NAME
 *                                    above, or with "follow" its own profile
 *   entry SCRIPT NAME                a request for SCRIPT starts in NAME, and
 *                                    NAME is the script's own profile
 *   transition FROM SCRIPT TO        entering SCRIPT in FROM moves to TO
 *
 * EVENT is request_start, request_end, script_enter or script_exit.
 * SYSCALL is a name or a number, "*" for every syscall, or "-NAME" to take
 * one out again. SCRIPT is the script's absolute path as the PHP worker sees
 * it, with symbolic links resolved; it is hashed as written (sha256.c). A
 * SCRIPT that does not start with "/" is taken as the 64-bit hash itself.
 * A profile's id is its position among the "profile" lines, by first mention.
 *
 * "base" is for what a process does whatever script it runs, such as taking
 * memory. It is applied once the whole file is read, to every profile that
 * is in use: one that lists a syscall, one that a transition leads to, and
 * the deny profile. A recording gives a script that ran one or the other; a
 * profile that lists nothing and that nothing leads to stays empty, and an
 * empty profile is one that allows nothing. With "transitions follow" any
 * script with an entry can be entered, so every profile an entry names is in
 * use: a script that was never recorded then runs on the base set alone.
 *
 * "deny" is needed only with a script_enter probe. Without it the bundle
 * names the default profile, which then nothing uses as such.
 *
 * A script that is entered with no transition from there and no entry is one
 * the policy does not know. When the policy enforces, the module kills the
 * process at that enter, and no line here changes that: a policy with a
 * script_enter probe needs an entry for every script that may run, eval'd
 * code (script 1) included. A request for a script without an entry is not
 * an enter: it starts in the default profile.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loader.h"
#include "syscalls.h"

const char *const mode_names[] = {
	[SECEX_MODE_LOG]	= "log",
	[SECEX_MODE_ERRNO]	= "errno",
	[SECEX_MODE_KILL]	= "kill",
};

const char *const event_names[] = {
	[SECEX_EV_REQUEST_START]	= "request_start",
	[SECEX_EV_REQUEST_END]		= "request_end",
	[SECEX_EV_SCRIPT_ENTER]		= "script_enter",
	[SECEX_EV_SCRIPT_EXIT]		= "script_exit",
};

const char *const no_trans_names[] = {
	[SECEX_NO_TRANS_DENY]	= "deny",
	[SECEX_NO_TRANS_FOLLOW]	= "follow",
};

#define NR_MODES	(sizeof(mode_names) / sizeof(mode_names[0]))
#define NR_NO_TRANS	(sizeof(no_trans_names) / sizeof(no_trans_names[0]))
#define NR_EVENTS	(sizeof(event_names) / sizeof(event_names[0]))

/* A profile named on a line, looked up once the whole file is read. */
struct ref {
	char *name;
	unsigned int line;
};

static const char *file;
static unsigned int line;
static char *rest;		/* what strtok_r() has left of the line */

static void bad(const char *fmt, ...)
	__attribute__((noreturn, format(printf, 1, 2)));

static void bad(const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "secex-load: %s:%u: ", file, line);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static void *grow(void *array, size_t nr, size_t size)
{
	array = realloc(array, (nr + 1) * size);
	if (!array)
		die("out of memory");
	return array;
}

static char *copy(const char *s)
{
	char *c = strdup(s);

	if (!c)
		die("out of memory");
	return c;
}

static char *word(void)
{
	return strtok_r(NULL, " \t\r\n", &rest);
}

static char *need(const char *what)
{
	char *w = word();

	if (!w)
		bad("%s is missing", what);
	return w;
}

static void end_of_line(void)
{
	char *w = word();

	if (w)
		bad("unexpected \"%s\"", w);
}

static int lookup(const char *const names[], size_t nr, const char *name)
{
	size_t i;

	for (i = 0; i < nr; i++)
		if (!strcmp(names[i], name))
			return i;
	return -1;
}

static struct ref profile_ref(const char *what)
{
	struct ref r = { copy(need(what)), line };

	return r;
}

/* A script: an absolute path, hashed as written, or the hash as a number. */
static __u64 script(char **label)
{
	char *w = need("a script"), *end;
	__u64 v;

	if (label)
		*label = copy(w);
	if (w[0] == '/')
		return script_hash(w);

	errno = 0;
	v = strtoull(w, &end, 0);
	if (end == w || *end || errno)
		bad("\"%s\" is not a script; write an absolute path or a 64-bit hash",
		    w);
	return v;
}

static int profile_id(const struct policy *p, const char *name)
{
	size_t i;

	for (i = 0; i < p->nr_profiles; i++)
		if (!strcmp(p->profiles[i].name, name))
			return i;
	return -1;
}

static __u16 resolve(const struct policy *p, const struct ref *r)
{
	int id = profile_id(p, r->name);

	if (id < 0) {
		line = r->line;
		bad("there is no profile \"%s\"", r->name);
	}
	return id;
}

/* The number of a syscall given by name or by number, or -1. */
static int syscall_nr(const char *s)
{
	unsigned long nr;
	char *end;
	size_t i;

	for (i = 0; i < sizeof(syscalls) / sizeof(syscalls[0]); i++)
		if (!strcmp(syscalls[i].name, s))
			return syscalls[i].nr;

	nr = strtoul(s, &end, 0);
	if (end == s || *end || nr >= SECEX_NR_SYSCALLS)
		return -1;
	return nr;
}

/* The name a policy can use for syscall @nr, or NULL when it has none. */
const char *syscall_name(unsigned int nr)
{
	size_t i;

	for (i = 0; i < sizeof(syscalls) / sizeof(syscalls[0]); i++)
		if (syscalls[i].nr == nr)
			return syscalls[i].name;
	return NULL;
}

/* "profile NAME [SYSCALL...]" */
static void profile_line(struct policy *p)
{
	const char *name = need("a profile name");
	struct policy_profile *pr;
	int id = profile_id(p, name), nr;
	char *w;

	if (id < 0) {
		if (p->nr_profiles == SECEX_MAX_PROFILES)
			bad("more than %u profiles", SECEX_MAX_PROFILES);
		p->profiles = grow(p->profiles, p->nr_profiles, sizeof(*pr));
		id = p->nr_profiles++;
		memset(&p->profiles[id], 0, sizeof(*pr));
		p->profiles[id].name = copy(name);
	}
	pr = &p->profiles[id];

	while ((w = word())) {
		if (!strcmp(w, "*")) {
			memset(pr->allow, 0xff, sizeof(pr->allow));
			continue;
		}
		nr = syscall_nr(w[0] == '-' ? w + 1 : w);
		if (nr < 0)
			bad("unknown syscall \"%s\"", w);
		/* The bundle's bit order: bit nr % 8 of byte nr / 8. */
		if (w[0] == '-')
			pr->allow[nr / 8] &= ~(1u << (nr % 8));
		else
			pr->allow[nr / 8] |= 1u << (nr % 8);
	}
}

/* "base SYSCALL..." */
static void base_line(struct policy *p)
{
	char *w = need("a syscall");
	int nr;

	do {
		nr = syscall_nr(w);
		if (nr < 0)
			bad("unknown syscall \"%s\"", w);
		p->base[nr / 8] |= 1u << (nr % 8);
	} while ((w = word()));
}

static int lists_nothing(const __u8 *allow)
{
	size_t i;

	for (i = 0; i < SECEX_PROFILE_BYTES; i++)
		if (allow[i])
			return 0;
	return 1;
}

/* "on EVENT PROVIDER:NAME [arg N]" */
static void on_line(struct policy *p)
{
	struct policy_event ev = { 0 };
	char *w, *colon, *end;
	int event;

	w = need("an event");
	event = lookup(event_names, NR_EVENTS, w);
	if (event < 0)
		bad("unknown event \"%s\"", w);
	ev.event = event;

	w = need("a probe, as provider:name");
	colon = strchr(w, ':');
	if (!colon || colon == w || !colon[1])
		bad("\"%s\" is not a probe; write provider:name", w);
	*colon = '\0';
	ev.provider = copy(w);
	ev.name = copy(colon + 1);

	w = word();
	if (w) {
		if (strcmp(w, "arg"))
			bad("unexpected \"%s\"", w);
		w = need("an argument number");
		ev.arg = strtoul(w, &end, 10);
		if (end == w || *end || !ev.arg)
			bad("\"%s\" is not an argument number; they start at 1", w);
		end_of_line();
	}

	p->events = grow(p->events, p->nr_events, sizeof(ev));
	p->events[p->nr_events++] = ev;
}

static int entry_cmp(const void *a, const void *b)
{
	const struct policy_entry *x = a, *y = b;

	return x->script < y->script ? -1 : x->script > y->script;
}

static int trans_cmp(const void *a, const void *b)
{
	const struct secex_trans_desc *x = a, *y = b;

	if (x->from != y->from)
		return x->from < y->from ? -1 : 1;
	return x->script < y->script ? -1 : x->script > y->script;
}

void policy_read(const char *path, struct policy *p)
{
	struct ref idle = { 0 }, dflt = { 0 }, deny = { 0 };
	struct ref *entry_refs = NULL, *from_refs = NULL, *to_refs = NULL;
	int have_mode = 0, have_no_trans = 0, mode;
	char *buf = NULL, *hash, *kw;
	size_t cap = 0, i;
	FILE *f;

	memset(p, 0, sizeof(*p));
	file = path;
	line = 0;

	f = fopen(path, "r");
	if (!f)
		die("%s: %s", path, strerror(errno));

	while (getline(&buf, &cap, f) != -1) {
		line++;
		hash = strchr(buf, '#');
		if (hash)
			*hash = '\0';
		kw = strtok_r(buf, " \t\r\n", &rest);
		if (!kw)
			continue;

		if (!strcmp(kw, "mode")) {
			if (have_mode)
				bad("a second \"mode\"");
			mode = lookup(mode_names, NR_MODES, need("a mode"));
			if (mode < 0)
				bad("the mode is log, errno or kill");
			p->mode = mode;
			have_mode = 1;
			end_of_line();
		} else if (!strcmp(kw, "probes")) {
			if (p->probed_file)
				bad("a second \"probes\": all sites are in one file");
			p->probed_file = copy(need("a file"));
			end_of_line();
		} else if (!strcmp(kw, "on")) {
			on_line(p);
		} else if (!strcmp(kw, "profile")) {
			profile_line(p);
		} else if (!strcmp(kw, "base")) {
			base_line(p);
		} else if (!strcmp(kw, "idle")) {
			if (idle.name)
				bad("a second \"idle\"");
			idle = profile_ref("a profile name");
			end_of_line();
		} else if (!strcmp(kw, "default")) {
			if (dflt.name)
				bad("a second \"default\"");
			dflt = profile_ref("a profile name");
			end_of_line();
		} else if (!strcmp(kw, "deny")) {
			if (deny.name)
				bad("a second \"deny\"");
			deny = profile_ref("a profile name");
			end_of_line();
		} else if (!strcmp(kw, "transitions")) {
			if (have_no_trans)
				bad("a second \"transitions\"");
			mode = lookup(no_trans_names, NR_NO_TRANS,
				      need("deny or follow"));
			if (mode < 0)
				bad("\"transitions\" is deny or follow");
			p->no_trans = mode;
			have_no_trans = 1;
			end_of_line();
		} else if (!strcmp(kw, "entry")) {
			p->entries = grow(p->entries, p->nr_entries,
					  sizeof(*p->entries));
			entry_refs = grow(entry_refs, p->nr_entries,
					  sizeof(*entry_refs));
			memset(&p->entries[p->nr_entries], 0, sizeof(*p->entries));
			p->entries[p->nr_entries].script =
				script(&p->entries[p->nr_entries].label);
			entry_refs[p->nr_entries++] = profile_ref("a profile name");
			end_of_line();
		} else if (!strcmp(kw, "transition")) {
			p->trans = grow(p->trans, p->nr_trans, sizeof(*p->trans));
			from_refs = grow(from_refs, p->nr_trans, sizeof(*from_refs));
			to_refs = grow(to_refs, p->nr_trans, sizeof(*to_refs));
			memset(&p->trans[p->nr_trans], 0, sizeof(*p->trans));
			from_refs[p->nr_trans] = profile_ref("the profile to move from");
			p->trans[p->nr_trans].script = script(NULL);
			to_refs[p->nr_trans++] = profile_ref("the profile to move to");
			end_of_line();
		} else {
			bad("unknown statement \"%s\"", kw);
		}
	}
	fclose(f);
	free(buf);

	/* What is left is about the file as a whole or names its own line. */
	line = 0;
	if (!have_mode)
		die("%s: no \"mode\"", path);
	if (!idle.name || !dflt.name)
		die("%s: \"idle\" and \"default\" must each name a profile", path);
	if (!p->probed_file != !p->nr_events)
		die("%s: \"probes\" and \"on\" go together", path);

	p->idle = resolve(p, &idle);
	p->dflt = resolve(p, &dflt);
	p->deny = deny.name ? resolve(p, &deny) : p->dflt;
	for (i = 0; i < p->nr_events && !deny.name; i++)
		if (p->events[i].event == SECEX_EV_SCRIPT_ENTER)
			die("%s: with a script_enter probe, \"deny\" must name a profile",
			    path);
	for (i = 0; i < p->nr_entries; i++)
		p->entries[i].profile = resolve(p, &entry_refs[i]);
	for (i = 0; i < p->nr_trans; i++) {
		p->trans[i].from = resolve(p, &from_refs[i]);
		p->trans[i].to = resolve(p, &to_refs[i]);
	}

	/*
	 * The base set, now that every line has been read: into the profiles
	 * that list something, that a transition leads to, or that is "deny";
	 * and into every script's own if scripts are followed.
	 */
	if (!lists_nothing(p->base)) {
		char *in_use = calloc(p->nr_profiles, 1);
		size_t b;

		if (!in_use)
			die("out of memory");
		for (i = 0; i < p->nr_profiles; i++)
			in_use[i] = !lists_nothing(p->profiles[i].allow);
		for (i = 0; i < p->nr_trans; i++)
			in_use[p->trans[i].to] = 1;
		if (deny.name)
			in_use[p->deny] = 1;
		for (i = 0; i < p->nr_entries &&
			    p->no_trans == SECEX_NO_TRANS_FOLLOW; i++)
			in_use[p->entries[i].profile] = 1;

		for (i = 0; i < p->nr_profiles; i++) {
			if (!in_use[i])
				continue;
			for (b = 0; b < SECEX_PROFILE_BYTES; b++)
				p->profiles[i].allow[b] |= p->base[b];
			p->nr_based++;
		}
		free(in_use);
	}

	/* The module wants both tables strictly sorted. */
	qsort(p->entries, p->nr_entries, sizeof(*p->entries), entry_cmp);
	for (i = 1; i < p->nr_entries; i++)
		if (p->entries[i].script == p->entries[i - 1].script)
			die("%s: two entries for one script, %s and %s", path,
			    p->entries[i - 1].label, p->entries[i].label);

	qsort(p->trans, p->nr_trans, sizeof(*p->trans), trans_cmp);
	for (i = 1; i < p->nr_trans; i++)
		if (!trans_cmp(&p->trans[i], &p->trans[i - 1]))
			die("%s: two transitions from \"%s\" for script %#llx",
			    path, p->profiles[p->trans[i].from].name,
			    (unsigned long long)p->trans[i].script);
}
