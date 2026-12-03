# Kernel side of secex

| Folder | What it is |
|---|---|
| `patches/` | One patch for Linux 6.12.119. It adds a hook to seccomp and a small per-task state, so that every system call of a tagged task is passed to a module. |
| `module/` | `secex.ko`, the module behind the hook. It holds the installed policy, follows each PHP worker through its requests and scripts, and decides each system call. |
| `uapi/secex_uapi.h` | The interface of the control device `/dev/secex`, shared with the loader. |

## Build

The patch is for x86-64. The commands below are for Ubuntu 22.04. The build
needs about 8 GB of free disk space and these packages:

```
sudo apt-get update
sudo apt-get install build-essential flex bison bc libssl-dev libelf-dev debhelper
```

1. Get Linux 6.12.119 and apply the patch:

   ```
   curl -LO https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.119.tar.xz
   tar xf linux-6.12.119.tar.xz
   cd linux-6.12.119
   patch -p1 < /path/to/kernel/patches/0001-seccomp-add-a-hook-for-the-secex-module.patch
   ```

2. Configure it. Start from the configuration of the kernel you run and
   turn on `CONFIG_SECEX`:

   ```
   cp /boot/config-$(uname -r) .config
   scripts/config --enable SECEX
   # Ubuntu only: its configuration names key files that only Ubuntu's
   # source has, and debug information that needs the tool pahole.
   scripts/config --set-str SYSTEM_TRUSTED_KEYS "" \
       --set-str SYSTEM_REVOCATION_KEYS "" --disable DEBUG_INFO_BTF
   make olddefconfig
   make localmodconfig        # press Enter at its questions
   ```

   `make localmodconfig` keeps only the modules that are loaded on this
   machine right now. Without it the build makes every module the
   distribution ships, which takes much longer. Leave it out when the
   kernel is for another machine.

3. Build the kernel as packages, install the kernel package and boot it:

   ```
   make -j$(nproc) bindeb-pkg
   sudo dpkg -i ../linux-image-6.12.119_*.deb
   sudo reboot
   ```

   After the reboot, `uname -r` prints `6.12.119`. On a 2-CPU virtual
   machine the build took 21 minutes. On a distribution without `dpkg`,
   build and install the kernel as you usually do.

4. Build the module against that tree and load it:

   ```
   cd linux-6.12.119
   make -C /path/to/kernel/module KDIR=$PWD
   sudo insmod /path/to/kernel/module/secex.ko
   ls -l /dev/secex
   ```

   The kernel log then says that the module taints the kernel, because it
   is built outside the kernel tree and is not signed. That is expected.
