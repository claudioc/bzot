########################
# Bzot's Makefile
########################
CC := gcc
CFLAGS := -Wall -Wextra -g
PROG := bzot
SRCS := main.c lib/net.c lib/http.c
OBJS := $(SRCS:.c=.o)

UNIT_TEST := tests/test_unit
UNIT_SRCS := tests/test_unit.c lib/net.c lib/http.c

$(PROG): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

$(UNIT_TEST): $(UNIT_SRCS)
	$(CC) $(CFLAGS) -I. -o $@ $^

.PHONY: test clean

test: $(PROG) $(UNIT_TEST)
	./$(UNIT_TEST)
	python3 -m unittest discover -s tests -v

clean:
	rm -f $(PROG) $(OBJS) $(UNIT_TEST)
