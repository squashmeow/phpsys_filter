# SPDX-License-Identifier: MIT
# secex-load, the one-shot loader. See README.md.
#
#   make               build secex-load
#   make STATIC=1      a static binary, for a guest without libraries
#   make syscalls      regenerate syscalls.h from the kernel tree in KTREE

CFLAGS   ?= -O2 -Wall -Wextra
CPPFLAGS += -I../kernel/uapi
LDFLAGS  += $(if $(STATIC),-static)
KTREE    ?= ../build/linux

OBJS := secex-load.o usdt.o policy.o sha256.o

secex-load: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS)

$(OBJS): loader.h ../kernel/uapi/secex_uapi.h
policy.o: syscalls.h

syscalls:
	./gen-syscalls.sh $(KTREE)/arch/x86/entry/syscalls/syscall_64.tbl \
		"Linux $$($(MAKE) -s -C $(KTREE) kernelversion)" > syscalls.h

clean:
	rm -f secex-load $(OBJS)

.PHONY: syscalls clean
