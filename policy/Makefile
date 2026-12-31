CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -D_GNU_SOURCE
INCLUDE = -I../include
TARGETS = ushield-policy ushield-policy-ctl

all: $(TARGETS)

ushield-policy: src/main.c
	$(CC) $(CFLAGS) $(INCLUDE) -pthread src/main.c -o $@
	chmod 0755 $@

ushield-policy-ctl: src/ctl.c
	$(CC) $(CFLAGS) $(INCLUDE) src/ctl.c -o $@
	chmod 0755 $@

clean:
	rm -f $(TARGETS)
