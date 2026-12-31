CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -pedantic -O2 -D_GNU_SOURCE
INCLUDE = -I../include
TARGETS = ushield-run

all: $(TARGETS)

# The HTTP daemon moved to its own µSystems project. This tree ships only the
# launcher and the shared layer code used by the smoke test.
ushield-run: src/run.c src/layer.c
	$(CC) $(CFLAGS) $(INCLUDE) src/run.c src/layer.c -o $@

clean:
	rm -f $(TARGETS)
