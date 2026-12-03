# SPDX-License-Identifier: GPL-2.0
# Builds secex.ko against a kernel tree that carries ../patches and has
# CONFIG_SECEX=y. KDIR is that tree; the default is the running kernel's.
KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
