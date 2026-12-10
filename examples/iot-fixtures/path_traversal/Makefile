CC ?= cc
CFLAGS ?= -Wall -Wextra -g -O0
.PHONY: all clean
all: fixture
fixture: main.c
	$(CC) $(CFLAGS) -o $@ $<
clean:
	rm -f fixture
