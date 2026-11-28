########################
# Bzot's Makefile
########################
CC := gcc
CFLAGS := -Wall -Wextra -g
LDFLAGS :=

# Build with OpenSSL TLS support by default; pass TLS=0 for a zero-deps HTTP-only build.
TLS ?= 1
ifeq ($(TLS),1)
  OPENSSL_PREFIX := $(shell brew --prefix openssl@3 2>/dev/null)
  ifneq ($(OPENSSL_PREFIX),)
    OPENSSL_CFLAGS := -I$(OPENSSL_PREFIX)/include
    OPENSSL_LDFLAGS := -L$(OPENSSL_PREFIX)/lib -lssl -lcrypto
  else
    OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
    OPENSSL_LDFLAGS := $(shell pkg-config --libs openssl 2>/dev/null)
    ifeq ($(OPENSSL_LDFLAGS),)
      OPENSSL_LDFLAGS := -lssl -lcrypto
    endif
  endif
  CFLAGS += -DBZOT_USE_TLS $(OPENSSL_CFLAGS)
  LDFLAGS += $(OPENSSL_LDFLAGS)
endif

PROG := bzot
SRCS := main.c lib/net.c lib/http.c lib/tls.c
OBJS := $(SRCS:.c=.o)

UNIT_TEST := tests/test_unit
UNIT_SRCS := tests/test_unit.c lib/net.c lib/http.c lib/tls.c

$(PROG): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

$(UNIT_TEST): $(UNIT_SRCS)
	$(CC) $(CFLAGS) -I. -o $@ $^ $(LDFLAGS)

PREFIX ?= /usr/local
BINDIR := $(PREFIX)/bin

.PHONY: install uninstall test clean

install: $(PROG)
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(PROG) $(DESTDIR)$(BINDIR)/$(PROG)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(PROG)

test: $(PROG) $(UNIT_TEST)
	./$(UNIT_TEST)
	python3 -m unittest discover -s tests -v

clean:
	rm -f $(PROG) $(OBJS) $(UNIT_TEST)
