PREFIX ?= /usr/local
DIST_DIR ?= dist

CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -D_GNU_SOURCE
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all daemon kernel tests smoke clean load unload install install-dist

all: daemon kernel tests

daemon:
	@echo "==> userspace daemon (ushieldd)"
	$(MAKE) -C daemon

kernel:
	@echo "==> kernel module (ushield.ko)"
	$(MAKE) -C kernel

tests: smoke
	@echo "==> building test target"
	mkdir -p $(DIST_DIR)
	$(CC) $(CFLAGS) tests/test_target.c -o $(DIST_DIR)/test_target

smoke:
	@echo "==> building smoke test"
	mkdir -p $(DIST_DIR)
	$(CC) $(CFLAGS) -Iinclude tests/ushield_smoke.c -o $(DIST_DIR)/ushield_smoke

# Convenience for a dev box with kernel headers. Loading requires root.
load: kernel
	sudo insmod kernel/ushield.ko

unload:
	sudo rmmod ushield

clean:
	$(MAKE) -C daemon clean
	$(MAKE) -C kernel clean
	rm -rf $(DIST_DIR)

# Stage everything for copying into a VM / packaging.
install-dist: all
	@echo "==> staging into ./$(DIST_DIR)"
	mkdir -p $(DIST_DIR)/bin $(DIST_DIR)/module
	cp daemon/ushieldd $(DIST_DIR)/bin/
	cp daemon/ushield-run $(DIST_DIR)/bin/
	cp kernel/ushield.ko $(DIST_DIR)/module/
	cp configs/ushield.conf $(DIST_DIR)/

install: all
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 daemon/ushieldd $(DESTDIR)$(PREFIX)/bin/
	$(MAKE) -C kernel modules_install
