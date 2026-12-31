PREFIX ?= /usr/local
DIST_DIR ?= dist

CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -D_GNU_SOURCE
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all launcher kernel tests policy callback personality box translator runtime smoke clean load unload install install-dist

all: launcher kernel tests policy callback personality box translator runtime

launcher:
	@echo "==> userspace launcher (ushield-run)"
	$(MAKE) -C tools

policy:
	@echo "==> userspace policy engine (ushield-policy)"
	$(MAKE) -C policy

callback:
	@echo "==> callback agent (ushield-callback-agent)"
	$(MAKE) -C callback

personality:
	@echo "==> OS personality (ushield-personality)"
	$(MAKE) -C personality

box:
	@echo "==> box bundle tool (ushield-box)"
	$(MAKE) -C box

translator:
	@echo "==> translator base (ushield-translator)"
	$(MAKE) -C translator

runtime:
	@echo "==> OS runtime base (ushield-runtime)"
	$(MAKE) -C runtime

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
	$(CC) $(CFLAGS) -Iinclude tests/ushield_smoke.c tools/src/layer.c -o $(DIST_DIR)/ushield_smoke
	chmod 0755 $(DIST_DIR)/ushield_smoke

# Convenience for a dev box with kernel headers. Loading requires root.
load: kernel
	sudo insmod kernel/ushield.ko

unload:
	sudo rmmod ushield

clean:
	$(MAKE) -C tools clean
	$(MAKE) -C policy clean
	$(MAKE) -C callback clean
	$(MAKE) -C personality clean
	$(MAKE) -C box clean
	$(MAKE) -C translator clean
	$(MAKE) -C runtime clean
	$(MAKE) -C kernel clean
	rm -rf $(DIST_DIR)

# Stage everything for copying into a VM / packaging.
install-dist: all
	@echo "==> staging into ./$(DIST_DIR)"
	mkdir -p $(DIST_DIR)/bin $(DIST_DIR)/module
	cp tools/ushield-run $(DIST_DIR)/bin/
	cp policy/ushield-policy $(DIST_DIR)/bin/
	cp policy/ushield-policy-ctl $(DIST_DIR)/bin/
	cp callback/ushield-callback-agent $(DIST_DIR)/bin/
	cp callback/ushield-callback-ctl $(DIST_DIR)/bin/
	cp personality/ushield-personality $(DIST_DIR)/bin/
	cp box/ushield-box $(DIST_DIR)/bin/
	cp translator/ushield-translator $(DIST_DIR)/bin/
	cp runtime/ushield-runtime $(DIST_DIR)/bin/
	cp kernel/ushield.ko $(DIST_DIR)/module/
	cp configs/ushield.conf $(DIST_DIR)/

install: all
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 tools/ushield-run $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 policy/ushield-policy $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 policy/ushield-policy-ctl $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 callback/ushield-callback-agent $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 callback/ushield-callback-ctl $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 personality/ushield-personality $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 box/ushield-box $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 translator/ushield-translator $(DESTDIR)$(PREFIX)/bin/
	install -m 0755 runtime/ushield-runtime $(DESTDIR)$(PREFIX)/bin/
	$(MAKE) -C kernel modules_install
