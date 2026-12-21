obj-m += ushield.o
ushield-objs := src/main.o src/container.o src/process.o src/event.o src/privilege.o src/group.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

default:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
