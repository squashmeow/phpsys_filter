# SPDX-License-Identifier: MIT
# secex-load, the one-shot loader. See README.md.
#
#   make                      build secex-load
#   make STATIC=1             a static binary, for a guest without libraries
#   make syscalls KTREE=DIR   regenerate syscalls.h from the Linux source
#                             tree in DIR

CFLAGS   ?= -O2 -Wall -Wextra
CPPFLAGS += -I../kernel/uapi
LDFLAGS  += $(if $(STATIC),-static)

OBJS := secex-load.o usdt.o policy.o sha256.o

secex-load: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS)

$(OBJS): loader.h ../kernel/uapi/secex_uapi.h
policy.o: syscalls.h

# syscalls.h is replaced only when the new one could be written.
syscalls:
	@test -n "$(KTREE)" || \
		{ echo "usage: make syscalls KTREE=<Linux source tree>" >&2; exit 1; }
	./gen-syscalls.sh $(KTREE)/arch/x86/entry/syscalls/syscall_64.tbl \
		"Linux v$$($(MAKE) -s -C $(KTREE) kernelversion)" > syscalls.h.tmp
	mv syscalls.h.tmp syscalls.h

clean:
	rm -f secex-load $(OBJS) syscalls.h.tmp

.PHONY: syscalls clean
