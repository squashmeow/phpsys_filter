// SPDX-License-Identifier: GPL-2.0
/*
 * secex: the control device, /dev/secex, for root only. The loader installs
 * the policy through it once and exits; nothing has to keep the device open
 * afterwards.
 */
#include <linux/capability.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "secex.h"

static long secex_ioc_install(void __user *uarg)
{
	struct secex_install req;
	void *bundle;
	long ret;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	if (req.pad)
		return -EINVAL;
	if (req.size < sizeof(struct secex_bundle_hdr) ||
	    req.size > SECEX_BUNDLE_MAX)
		return -EINVAL;

	bundle = vmemdup_user(u64_to_user_ptr(req.bundle), req.size);
	if (IS_ERR(bundle))
		return PTR_ERR(bundle);

	ret = secex_install(bundle, req.size);
	kvfree(bundle);
	return ret;
}

static long secex_ioc_status(void __user *uarg)
{
	const struct secex_set *set = secex_active();
	struct secex_status st = {
		.abi_version	= SECEX_ABI_VERSION,
		.tagged_tasks	= atomic_read(&secex_tagged),
		.misses		= atomic64_read(&secex_misses),
		.no_trans	= atomic64_read(&secex_no_trans),
		.deep_enters	= atomic64_read(&secex_deep_enters),
	};

	if (set) {
		st.installed = 1;
		st.mode = set->mode;
		st.nr_profiles = set->nr_profiles;
		st.nr_probes = set->nr_probes;
	}

	return copy_to_user(uarg, &st, sizeof(st)) ? -EFAULT : 0;
}

/*
 * Copy out what the profiles missed so far. Tasks may set bits meanwhile; a
 * bit is only ever set, so the copy is never wrong, only a moment old.
 */
static long secex_ioc_misses(void __user *uarg)
{
	const struct secex_set *set = secex_active();
	struct secex_misses req;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	if (!set)
		return -ENOENT;
	if (req.pad || req.nr_profiles != set->nr_profiles)
		return -EINVAL;

	if (copy_to_user(u64_to_user_ptr(req.buf), set->missed,
			 (size_t)set->nr_profiles * SECEX_PROFILE_BYTES))
		return -EFAULT;
	return 0;
}

/* The same for the script enters that found no transition. */
static long secex_ioc_trans(void __user *uarg)
{
	const struct secex_set *set = secex_active();
	struct secex_misses req;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	if (!set)
		return -ENOENT;
	if (req.pad || req.nr_profiles != set->nr_profiles)
		return -EINVAL;

	if (copy_to_user(u64_to_user_ptr(req.buf), set->no_trans,
			 SECEX_TRANS_BYTES(set->nr_profiles)))
		return -EFAULT;
	return 0;
}

/* Test hook: lets a test tag itself without a probe site, then exec. */
static long secex_ioc_tag_self(void __user *uarg)
{
	struct secex_set *set = secex_active();
	u32 profile;

	if (get_user(profile, (u32 __user *)uarg))
		return -EFAULT;
	if (!set)
		return -ENOENT;
	if (profile >= set->nr_profiles)
		return -EINVAL;

	return secex_task_tag(set, profile);
}

static long secex_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	switch (cmd) {
	case SECEX_IOC_INSTALL:
		return secex_ioc_install(uarg);
	case SECEX_IOC_STATUS:
		return secex_ioc_status(uarg);
	case SECEX_IOC_TAG_SELF:
		return secex_ioc_tag_self(uarg);
	case SECEX_IOC_MISSES:
		return secex_ioc_misses(uarg);
	case SECEX_IOC_TRANS:
		return secex_ioc_trans(uarg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations secex_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= secex_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
	.llseek		= noop_llseek,
};

static struct miscdevice secex_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "secex",
	.fops	= &secex_fops,
	.mode	= 0600,
};

int secex_ioctl_init(void)
{
	return misc_register(&secex_misc);
}

void secex_ioctl_exit(void)
{
	misc_deregister(&secex_misc);
}
