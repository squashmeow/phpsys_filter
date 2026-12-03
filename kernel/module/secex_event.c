// SPDX-License-Identifier: GPL-2.0
/*
 * secex: events from PHP.
 *
 * The policy the loader installs lists the probe sites: the USDT probes in
 * one PHP binary (php_secex.so or php-fpm) where a request starts or ends
 * and where a script is entered or left. At install the module puts a
 * uprobe on each site. When a PHP worker reaches one, the handler runs in
 * that worker and passes the event to the state machine in secex_stack.c.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitops.h>
#include <linux/bits.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>
#include <linux/uprobes.h>

#include "secex.h"

/*
 * Read the event's argument as the probe site left it: a constant, a
 * register, or user memory at a register plus an offset. Arguments are
 * integers; no string is ever copied. The value is cut to arg->size bytes and
 * then zero- or sign-extended.
 *
 * The parser checked the spec, so the register offset and the size are valid
 * here. Reading user memory may fault and sleep, which a uprobe handler may.
 * Returns -EFAULT when that memory is not there.
 */
static int secex_probe_arg(const struct secex_arg *arg, struct pt_regs *regs,
			   u64 *val)
{
	unsigned int bits = 8 * arg->size;
	unsigned long addr;
	u64 v = 0;

	switch (arg->kind) {
	case SECEX_ARG_NONE:
		*val = 0;
		return 0;
	case SECEX_ARG_CONST:
		v = arg->value;
		break;
	case SECEX_ARG_REG:
		v = regs_get_register(regs, arg->reg_off);
		break;
	case SECEX_ARG_REG_DEREF:
		addr = regs_get_register(regs, arg->reg_off) + arg->value;
		/* Little-endian: the low arg->size bytes of v. */
		if (copy_from_user(&v, (void __user *)addr, arg->size))
			return -EFAULT;
		break;
	}

	if (bits < 64)
		v = arg->is_signed ? (u64)sign_extend64(v, bits - 1) :
				     v & GENMASK_ULL(bits - 1, 0);

	*val = v;
	return 0;
}

static int secex_probe_handler(struct uprobe_consumer *uc, struct pt_regs *regs)
{
	struct secex_probe *probe = container_of(uc, struct secex_probe, uc);
	u64 arg;

	/* Probes go live before their set does, see secex_install(). */
	if (secex_active() != probe->set)
		return 0;

	/* An event whose argument cannot be read still happened. */
	if (secex_probe_arg(&probe->arg, regs, &arg))
		secex_task_event(probe->set, probe->event, NULL);
	else
		secex_task_event(probe->set, probe->event, &arg);
	return 0;
}

void secex_probes_unregister(struct secex_set *set)
{
	u32 i;

	for (i = 0; i < set->nr_probes; i++) {
		struct secex_probe *probe = &set->probes[i];

		if (!probe->uprobe)
			continue;
		uprobe_unregister_nosync(probe->uprobe, &probe->uc);
		probe->uprobe = NULL;
	}

	/* Wait until no handler can still be running. */
	uprobe_unregister_sync();
}

int secex_probes_register(struct secex_set *set)
{
	struct inode *inode;
	u32 i;

	if (!set->nr_probes)
		return 0;

	inode = d_real_inode(set->probe_path.dentry);

	for (i = 0; i < set->nr_probes; i++) {
		struct secex_probe *probe = &set->probes[i];
		struct uprobe *uprobe;

		probe->set = set;
		probe->uc.handler = secex_probe_handler;

		uprobe = uprobe_register(inode, probe->offset,
					 probe->ref_ctr_offset, &probe->uc);
		if (IS_ERR(uprobe)) {
			/* The uprobes core gives no reason of its own. */
			pr_info("install failed: probe %u cannot be registered (%ld)\n",
				i, PTR_ERR(uprobe));
			secex_probes_unregister(set);
			return PTR_ERR(uprobe);
		}
		probe->uprobe = uprobe;
	}

	return 0;
}
