// SPDX-License-Identifier: MIT
/*
 * secex-load: the USDT probe sites of an x86-64 ELF file.
 *
 * A USDT probe is a nop in the code plus a note in the section .note.stapsdt.
 * The note gives the address of the nop, the address of an optional
 * semaphore, and a string that says where each argument is when the nop is
 * reached, such as "8@%rdi -4@-20(%rbp)". This file reads the notes, turns
 * the addresses into file offsets and one argument's description into a
 * struct secex_arg, which is what the kernel module wants.
 *
 * The note layout is the one SystemTap documents:
 * https://sourceware.org/systemtap/wiki/UserSpaceProbeImplementation
 */
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <asm/ptrace.h>

#include "loader.h"

#define NT_STAPSDT	3
#define ALIGN4(x)	(((x) + 3) & ~(__u64)3)

/* A pointer to @len bytes at @off of the file, after checking they exist. */
static const void *at(const struct usdt_file *f, __u64 off, __u64 len)
{
	if (off > f->size || len > f->size - off)
		die("%s: not a complete ELF file", f->path);
	return f->map + off;
}

static const Elf64_Shdr *find_section(const struct usdt_file *f,
				      const Elf64_Ehdr *eh, const char *name)
{
	const Elf64_Shdr *sh, *str;
	const char *names;
	size_t len = strlen(name) + 1;
	unsigned int i;

	if (!eh->e_shnum || eh->e_shentsize != sizeof(*sh) ||
	    eh->e_shstrndx >= eh->e_shnum)
		die("%s: no usable section headers", f->path);

	sh = at(f, eh->e_shoff, (__u64)eh->e_shnum * sizeof(*sh));
	str = &sh[eh->e_shstrndx];
	names = at(f, str->sh_offset, str->sh_size);

	for (i = 0; i < eh->e_shnum; i++) {
		if (sh[i].sh_name < str->sh_size &&
		    len <= str->sh_size - sh[i].sh_name &&
		    !memcmp(names + sh[i].sh_name, name, len))
			return &sh[i];
	}
	return NULL;
}

/*
 * The file offset of the byte that is loaded at @vaddr, which must be in a
 * loaded segment with the permission @flag and be part of the file.
 */
static int vaddr_to_offset(const struct usdt_file *f, const Elf64_Ehdr *eh,
			   __u64 vaddr, unsigned int flag, __u64 *offset)
{
	const Elf64_Phdr *ph;
	unsigned int i;

	if (eh->e_phentsize != sizeof(*ph))
		die("%s: no usable program headers", f->path);
	ph = at(f, eh->e_phoff, (__u64)eh->e_phnum * sizeof(*ph));

	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & flag) &&
		    vaddr >= ph[i].p_vaddr &&
		    vaddr - ph[i].p_vaddr < ph[i].p_filesz) {
			*offset = vaddr - ph[i].p_vaddr + ph[i].p_offset;
			return 1;
		}
	}
	return 0;
}

/* The next NUL-terminated string of a note, which ends at @end. */
static const char *note_string(const struct usdt_file *f, const char **pos,
			       const char *end)
{
	const char *s = *pos;
	const char *nul = s < end ? memchr(s, '\0', end - s) : NULL;

	if (!nul)
		die("%s: a probe note is cut short", f->path);
	*pos = nul + 1;
	return s;
}

/*
 * A note's description is three addresses and three strings:
 *
 *   u64 pc         address of the nop
 *   u64 base       address of .stapsdt.base when the file was linked
 *   u64 semaphore  address of the semaphore, or 0
 *   provider, name, arguments
 *
 * If the file was relocated after linking, .stapsdt.base moved along with
 * the code and the difference corrects the two other addresses.
 */
static void read_site(struct usdt_file *f, const Elf64_Ehdr *eh,
		      const Elf64_Shdr *base, const char *desc, __u64 len)
{
	struct usdt_site *site;
	const char *pos = desc + 3 * sizeof(__u64);
	__u64 addr[3];

	if (len < sizeof(addr))
		die("%s: a probe note is cut short", f->path);
	memcpy(addr, desc, sizeof(addr));

	f->sites = realloc(f->sites, (f->nr_sites + 1) * sizeof(*site));
	if (!f->sites)
		die("out of memory");
	site = &f->sites[f->nr_sites++];

	site->provider = note_string(f, &pos, desc + len);
	site->name = note_string(f, &pos, desc + len);
	site->args = note_string(f, &pos, desc + len);
	site->sem_offset = 0;

	if (base) {
		addr[0] += base->sh_addr - addr[1];
		if (addr[2])
			addr[2] += base->sh_addr - addr[1];
	}

	if (!vaddr_to_offset(f, eh, addr[0], PF_X, &site->offset))
		die("%s: probe %s:%s at %#llx is not in the file's code",
		    f->path, site->provider, site->name,
		    (unsigned long long)addr[0]);
	if (addr[2] &&
	    !vaddr_to_offset(f, eh, addr[2], PF_W, &site->sem_offset))
		die("%s: the semaphore of %s:%s at %#llx is not in the file's data",
		    f->path, site->provider, site->name,
		    (unsigned long long)addr[2]);
}

/* Map @path and collect its probe sites. A file without notes has none. */
void usdt_read(const char *path, struct usdt_file *f)
{
	const Elf64_Shdr *notes, *base;
	const Elf64_Ehdr *eh;
	const char *data;
	struct stat st;
	__u64 off, next;
	int fd;

	memset(f, 0, sizeof(*f));
	f->path = path;

	fd = open(path, O_RDONLY);
	if (fd < 0 || fstat(fd, &st))
		die("%s: %s", path, strerror(errno));
	if (!S_ISREG(st.st_mode))
		die("%s: not a regular file", path);
	f->size = st.st_size;
	f->map = mmap(NULL, f->size ? f->size : 1, PROT_READ, MAP_PRIVATE, fd, 0);
	if (f->map == MAP_FAILED)
		die("%s: %s", path, strerror(errno));
	close(fd);

	eh = at(f, 0, sizeof(*eh));
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_ident[EI_DATA] != ELFDATA2LSB || eh->e_machine != EM_X86_64)
		die("%s: not an x86-64 ELF file", path);

	notes = find_section(f, eh, ".note.stapsdt");
	if (!notes)
		return;
	base = find_section(f, eh, ".stapsdt.base");
	data = at(f, notes->sh_offset, notes->sh_size);

	/* Each note: a header, then the name and the description, padded to 4. */
	for (off = 0; off + sizeof(Elf64_Nhdr) <= notes->sh_size; off = next) {
		const Elf64_Nhdr *nh = (const void *)(data + off);
		__u64 name = off + sizeof(*nh);
		__u64 desc = name + ALIGN4((__u64)nh->n_namesz);

		next = desc + ALIGN4((__u64)nh->n_descsz);
		if (next > notes->sh_size)
			die("%s: .note.stapsdt is cut short", path);

		if (nh->n_type == NT_STAPSDT && nh->n_namesz == 8 &&
		    !memcmp(data + name, "stapsdt", 8))
			read_site(f, eh, base, data + desc, nh->n_descsz);
	}
}

/*
 * Registers by the names an argument can use, with the width each name
 * stands for. The module reads the whole 64-bit register and cuts the value
 * to the argument's size, so a narrower name only limits that size.
 */
static const struct reg {
	const char *name;
	__u16 off;
	__u8 bytes;
} regs[] = {
#define REG(n64, n32, n16, n8, field)				\
	{ n64, offsetof(struct pt_regs, field), 8 },		\
	{ n32, offsetof(struct pt_regs, field), 4 },		\
	{ n16, offsetof(struct pt_regs, field), 2 },		\
	{ n8, offsetof(struct pt_regs, field), 1 }
	REG("rax", "eax", "ax", "al", rax),
	REG("rbx", "ebx", "bx", "bl", rbx),
	REG("rcx", "ecx", "cx", "cl", rcx),
	REG("rdx", "edx", "dx", "dl", rdx),
	REG("rsi", "esi", "si", "sil", rsi),
	REG("rdi", "edi", "di", "dil", rdi),
	REG("rbp", "ebp", "bp", "bpl", rbp),
	REG("rsp", "esp", "sp", "spl", rsp),
	REG("r8", "r8d", "r8w", "r8b", r8),
	REG("r9", "r9d", "r9w", "r9b", r9),
	REG("r10", "r10d", "r10w", "r10b", r10),
	REG("r11", "r11d", "r11w", "r11b", r11),
	REG("r12", "r12d", "r12w", "r12b", r12),
	REG("r13", "r13d", "r13w", "r13b", r13),
	REG("r14", "r14d", "r14w", "r14b", r14),
	REG("r15", "r15d", "r15w", "r15b", r15),
#undef REG
};

static const struct reg *find_reg(const char *name, size_t len)
{
	size_t i;

	for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++)
		if (strlen(regs[i].name) == len &&
		    !memcmp(regs[i].name, name, len))
			return &regs[i];
	return NULL;
}

/*
 * Translate argument @n (from 1) of @site. Its text, also copied to @spec, is
 * "<size>@<operand>": a negative size means signed, and the operand is one of
 *
 *   $71          a constant
 *   %rdi         a register
 *   -20(%rbp)    memory at a register plus an offset; (%rbp) for offset 0
 *
 * Other operands exist (an index register, a symbol, a floating-point
 * register). The bundle format has no way to say them, so they end the load.
 */
void usdt_arg(const struct usdt_site *site, unsigned int n,
	      struct secex_arg *arg, char *spec, size_t spec_size)
{
	const char *s = site->args, *op, *close;
	const struct reg *reg;
	unsigned int i;
	long long val;
	size_t len;
	char *end;
	long size;

	for (i = 1; ; i++) {
		s += strspn(s, " ");
		len = strcspn(s, " ");
		if (!len)
			die("%s:%s has %u arguments, the policy asks for argument %u",
			    site->provider, site->name, i - 1, n);
		if (i == n)
			break;
		s += len;
	}
	if (len >= spec_size)
		die("%s:%s: argument %u is too long", site->provider,
		    site->name, n);
	memcpy(spec, s, len);
	spec[len] = '\0';

	memset(arg, 0, sizeof(*arg));

	size = strtol(spec, &end, 10);
	if (end == spec || *end != '@')
		goto unsupported;
	arg->is_signed = size < 0;
	size = labs(size);
	if (size != 1 && size != 2 && size != 4 && size != 8)
		goto unsupported;
	arg->size = size;
	op = end + 1;

	if (*op == '$') {
		val = strtoll(op + 1, &end, 0);
		if (end == op + 1 || *end)
			goto unsupported;
		arg->kind = SECEX_ARG_CONST;
		arg->value = val;
		return;
	}

	if (*op == '%') {
		reg = find_reg(op + 1, strlen(op + 1));
		if (!reg || arg->size > reg->bytes)
			goto unsupported;
		arg->kind = SECEX_ARG_REG;
		arg->reg_off = reg->off;
		return;
	}

	val = 0;
	if (*op != '(') {
		val = strtoll(op, &end, 0);
		if (end == op)
			goto unsupported;
		op = end;
	}
	close = strchr(op, ')');
	if (op[0] != '(' || op[1] != '%' || !close || close[1])
		goto unsupported;
	/* The address is a whole 64-bit register, and never one of two. */
	reg = find_reg(op + 2, close - (op + 2));
	if (!reg || reg->bytes != 8)
		goto unsupported;
	arg->kind = SECEX_ARG_REG_DEREF;
	arg->reg_off = reg->off;
	arg->value = val;
	return;

unsupported:
	die("%s:%s: argument %u is \"%s\", which a bundle cannot describe",
	    site->provider, site->name, n, spec);
}
