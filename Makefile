# Makefile for the sha256 library.
#
#   make            build static + shared libs and the test binary
#   make check      build and run the test suite
#   make memcheck   run the test suite under valgrind (no leaks / errors)
#   make clean      remove build products

CC      ?= cc
CSTD    ?= -std=c99
CFLAGS  ?= $(CSTD) -O2 -Wall -Wextra -Wpedantic -Isrc
LDFLAGS ?=

# Build output goes to the disposable tree (CLAUDE.md T2/T4).
# BUILD_TARGET_PREFIX comes from ~/.zshenv; the default keeps this
# working when it is unset, e.g. in a non-interactive shell.
BUILD_TARGET_PREFIX ?= /Users/thv/Claude/Projects
BUILD   := $(BUILD_TARGET_PREFIX)/_buildoutput/256-sha-gentle
SRC     := src/sha256.c
HDR     := src/sha256.h
STATIC  := $(BUILD)/libsha256.a
SHARED  := $(BUILD)/libsha256.so
TEST    := $(BUILD)/sha256_test

.PHONY: all check memcheck clean

all: $(STATIC) $(SHARED) $(TEST)

# Position-independent object for the shared library.
$(BUILD)/sha256.pic.o: $(SRC) $(HDR) | $(BUILD)
	$(CC) $(CFLAGS) -fPIC -c $(SRC) -o $@

# Plain object for the static library.
$(BUILD)/sha256.o: $(SRC) $(HDR) | $(BUILD)
	$(CC) $(CFLAGS) -c $(SRC) -o $@

$(STATIC): $(BUILD)/sha256.o
	$(AR) rcs $@ $^

$(SHARED): $(BUILD)/sha256.pic.o
	$(CC) -shared -o $@ $^ $(LDFLAGS)

# Test links against the static library.
$(TEST): test/sha256_test.c $(STATIC)
	$(CC) $(CFLAGS) test/sha256_test.c $(STATIC) -o $@ $(LDFLAGS)

check: $(TEST)
	./$(TEST)

memcheck: $(TEST)
	valgrind --error-exitcode=1 --leak-check=full --show-leak-kinds=all \
	         --track-origins=yes ./$(TEST)

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD)
