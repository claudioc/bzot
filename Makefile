########################
# Bzot's Makefile
########################
CC := gcc
UNAME_S := $(shell uname -s)

# Compiler flags:
# -Wall -Wextra              : enable thorough compiler warnings
# -O2 -g                     : optimize (also required for _FORTIFY_SOURCE) while keeping debug symbols
# -MMD -MP                   : auto-generate .d header dependency files so editing .h rebuilds affected .o files
# -D_FORTIFY_SOURCE=2        : compile-time/runtime bounds checks on libc functions (memcpy, snprintf, etc.)
# -fstack-protector-strong   : stack canaries to catch stack buffer overflows
# -fPIE                      : emit position-independent code for ASLR
CFLAGS := -Wall -Wextra -O2 -g -MMD -MP -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS := -lm

# Linux-only linker hardening (macOS links PIE and non-lazy/read-only segments by default):
# -pie                       : build a Position-Independent Executable (ASLR for main binary)
# -Wl,-z,relro,-z,now        : Full RELRO (mark GOT read-only after startup to block GOT overwrites)
ifeq ($(UNAME_S),Linux)
  LDFLAGS += -pie -Wl,-z,relro,-z,now
endif

# Build with OpenSSL TLS support by default; pass TLS=0 for a zero-deps HTTP-only build.
# Checks Homebrew's openssl@3 first (macOS), then pkg-config, then default system library paths.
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
SRCS := main.c lib/net.c lib/http.c lib/tls.c lib/bcrypt.c lib/auth.c lib/search.c lib/redirects.c lib/config.c lib/fs.c
OBJS := $(SRCS:.c=.o)
DEPS := $(OBJS:.o=.d)

UNIT_TEST := tests/test_unit
UNIT_SRCS := tests/test_unit.c lib/net.c lib/http.c lib/tls.c lib/bcrypt.c lib/auth.c lib/search.c lib/redirects.c lib/config.c lib/fs.c

FUZZ_BIN := tests/fuzz
FUZZ_SRCS := tests/fuzz.c lib/net.c lib/http.c lib/tls.c lib/bcrypt.c lib/auth.c lib/search.c lib/redirects.c lib/config.c lib/fs.c
LLVM_PREFIX := $(shell brew --prefix llvm 2>/dev/null)
ifneq ($(LLVM_PREFIX),)
  FUZZ_CC ?= $(LLVM_PREFIX)/bin/clang
else
  FUZZ_CC ?= clang
endif
FUZZ_ARGS ?= -max_total_time=30 -timeout=2 -close_fd_mask=2

$(PROG): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

$(UNIT_TEST): $(UNIT_SRCS)
	$(CC) $(CFLAGS) -I. -o $@ $^ $(LDFLAGS)

# Include auto-generated header dependency files (ignored if not built yet)
-include $(DEPS)

PREFIX ?= /usr/local
BINDIR := $(PREFIX)/bin

.PHONY: install uninstall test asan fuzz bench clean

install: $(PROG)
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(PROG) $(DESTDIR)$(BINDIR)/$(PROG)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(PROG)

# Run C unit tests followed by Python HTTP/HTTPS integration tests
test: $(PROG) $(UNIT_TEST)
	./$(UNIT_TEST)
	python3 -m unittest discover -s tests -v

# Build and run the C unit tests with AddressSanitizer (memory errors/leaks) and
# UndefinedBehaviorSanitizer (integer overflow, invalid shifts, etc.) enabled.
# Uses -O1 and -fno-omit-frame-pointer for fast, readable stack traces.
asan:
	$(CC) -Wall -Wextra -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -I. $(if $(filter 1,$(TLS)),-DBZOT_USE_TLS $(OPENSSL_CFLAGS)) -o $(UNIT_TEST) $(UNIT_SRCS) $(OPENSSL_LDFLAGS) -lm
	./$(UNIT_TEST)

# Build and run the libFuzzer harness under ASan/UBSan (requires LLVM clang;
# on macOS pass FUZZ_CC=$(brew --prefix llvm)/bin/clang). Customize via FUZZ_ARGS="...".
fuzz:
	$(FUZZ_CC) -Wall -Wextra -O1 -g -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -I. -o $(FUZZ_BIN) $(FUZZ_SRCS) -lm
	./$(FUZZ_BIN) $(FUZZ_ARGS)

# Run HTTP performance benchmarks (customize via BENCH_ARGS="...")
bench: $(PROG)
	python3 tests/bench.py $(BENCH_ARGS)

clean:
	rm -f $(PROG) $(OBJS) $(DEPS) $(UNIT_TEST) tests/test_unit.d $(FUZZ_BIN)
