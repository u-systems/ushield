CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -D_GNU_SOURCE
INCLUDE = -I../include
TARGETS = ushield-box

all: $(TARGETS)

ushield-box: src/box.c
	$(CC) $(CFLAGS) $(INCLUDE) src/box.c -o $@
	chmod 0755 $@

clean:
	rm -f $(TARGETS)
