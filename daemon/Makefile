CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -pedantic -O2 -D_GNU_SOURCE
INCLUDE = -I../include
TARGETS = ushieldd ushield-run

all: $(TARGETS)

ushieldd: src/main.c
	$(CC) $(CFLAGS) $(INCLUDE) $< -o $@

ushield-run: src/run.c
	$(CC) $(CFLAGS) $(INCLUDE) $< -o $@

clean:
	rm -f $(TARGETS)
