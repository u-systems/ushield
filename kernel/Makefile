obj-m += ushield.o
ushield-objs := src/main.o src/box.o src/process.o src/event.o src/privilege.o src/policy.o src/timer.o src/core.o src/signal.o src/callback.o src/arch/linux/x86_64.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

default:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
