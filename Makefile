# Makefile for the sha256 library.
#
#   make            build static + shared libs and the test binary
#   make check      build and run the test suite
#   make memcheck   run the test suite under valgrind (no leaks / errors)
#   make doc        rebuild doc/sha256.pdf (needs pdflatex, bibtex, graphviz)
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

.PHONY: all check memcheck doc clean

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
	$(TEST)

memcheck: $(TEST)
	valgrind --error-exitcode=1 --leak-check=full --show-leak-kinds=all \
	         --track-origins=yes $(TEST)

$(BUILD):
	mkdir -p $(BUILD)

# The write-up. Built out of tree, then the finished PDF is copied back
# into doc/ -- the checked-in PDF is this repo's product (CLAUDE.md T9).
# The two dataflow diagrams are generated from .dot sources with graphviz.
DOCB   := $(BUILD)/doc
DOCPDF := $(DOCB)/sha256.pdf
TEXRUN := cd $(DOCB) && TEXINPUTS=$(CURDIR)/doc: BIBINPUTS=$(CURDIR)/doc: \
          pdflatex -interaction=nonstopmode sha256

doc: $(DOCPDF)
	cp $(DOCPDF) doc/sha256.pdf

$(DOCB):
	mkdir -p $(DOCB)

$(DOCB)/schedule.pdf: doc/schedule.dot | $(DOCB)
	dot -Tpdf $< -o $@

$(DOCB)/round.pdf: doc/round.dot | $(DOCB)
	dot -Tpdf $< -o $@

$(DOCPDF): doc/sha256.tex doc/refs.bib $(DOCB)/schedule.pdf $(DOCB)/round.pdf | $(DOCB)
	$(TEXRUN)
	cd $(DOCB) && BIBINPUTS=$(CURDIR)/doc: bibtex sha256
	$(TEXRUN)
	$(TEXRUN)

clean:
	rm -rf $(BUILD)
