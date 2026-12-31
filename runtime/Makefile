CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -D_GNU_SOURCE
INCLUDE = -I../include
TARGETS = ushield-runtime

all: $(TARGETS)

ushield-runtime: src/linux.c
	$(CC) $(CFLAGS) $(INCLUDE) src/linux.c -o $@
	chmod 0755 $@

clean:
	rm -f $(TARGETS)
