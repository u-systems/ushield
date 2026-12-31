CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -D_GNU_SOURCE
INCLUDE = -I../include
TARGETS = ushield-callback-agent ushield-callback-ctl

all: $(TARGETS)

ushield-callback-agent: src/agent.c
	$(CC) $(CFLAGS) $(INCLUDE) src/agent.c -o $@
	chmod 0755 $@

ushield-callback-ctl: src/ctl.c
	$(CC) $(CFLAGS) $(INCLUDE) src/ctl.c -o $@
	chmod 0755 $@

clean:
	rm -f $(TARGETS)
