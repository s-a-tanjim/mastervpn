# The helper on macOS, and on Linux for tests. For Windows see WINDOWS-BUILD.md.
#
#   make check                   the tests that need neither the library nor a server
#   make PREFIX=<dir>            the helper, against build-library.sh's output in <dir>
#   make check-library PREFIX=…  the helper against a local server in Python
#   make fuzz                    the START parser with libFuzzer (needs clang)
#
# OUT takes the output (default: target/openconnect-helper of the repository).
PREFIX ?=
OUT ?= ../../target/openconnect-helper
CFLAGS ?= -O2 -g
WARNINGS := -std=c11 -Wall -Wextra -Werror -Wshadow -Wconversion -Wstrict-prototypes -Wmissing-prototypes -Wvla
SYSTEM := $(shell uname -s)
HARDENING := -fstack-protector-strong
SANITIZE := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
ifeq ($(SYSTEM),Darwin)
CPPFLAGS += -D_DARWIN_C_SOURCE
LINK := -Wl,-rpath,@loader_path
HARDENING += -D_FORTIFY_SOURCE=2
else
CPPFLAGS += -D_GNU_SOURCE
LINK := -Wl,-rpath,$(abspath $(PREFIX))/lib -Wl,-z,relro,-z,now -pie
HARDENING += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE
endif

PURE := channel.c forms.c report.c text.c
HEADERS := channel.h forms.h platform.h report.h text.h
TESTS := $(patsubst tests/test_%.c,$(OUT)/test_%,$(wildcard tests/test_*.c))

.PHONY: helper check check-library fuzz clean
helper: $(OUT)/openconnect-helper

$(OUT):
	mkdir -p $@

$(OUT)/openconnect-helper: helper.c platform_unix.c $(PURE) $(HEADERS) | $(OUT)
	@test -n "$(PREFIX)" || { echo "PREFIX is not set" >&2; exit 1; }
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -I$(PREFIX)/include \
		-o $@ helper.c platform_unix.c $(PURE) $(LINK) -L$(PREFIX)/lib -lopenconnect -lpthread

$(OUT)/test_%: tests/test_%.c tests/test.h $(PURE) $(HEADERS) | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(SANITIZE) -I. -o $@ $< $(PURE)

$(OUT)/fuzz_start_replay: tests/fuzz_start.c $(PURE) $(HEADERS) | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(SANITIZE) -DREPLAY -I. -o $@ $< $(PURE)

check: $(TESTS) $(OUT)/fuzz_start_replay
	@set -e; for test in $^; do $$test; done

check-library: helper
	python3 tests/library_test.py $(OUT)/openconnect-helper

fuzz: tests/fuzz_start.c $(PURE) $(HEADERS) | $(OUT)
	clang $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -fsanitize=fuzzer,address,undefined -I. -o $(OUT)/fuzz_start $< $(PURE)
	$(OUT)/fuzz_start -max_total_time=60 -max_len=4096

clean:
	rm -rf $(OUT)
