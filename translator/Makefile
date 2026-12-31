CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -O2 -D_GNU_SOURCE
INCLUDE = -I../include
TARGETS = ushield-translator

all: $(TARGETS)

ushield-translator: src/main.c
	$(CC) $(CFLAGS) $(INCLUDE) src/main.c -o $@
	chmod 0755 $@

clean:
	rm -f $(TARGETS)
