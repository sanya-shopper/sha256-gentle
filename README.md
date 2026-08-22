# sha256-gentle

A small, portable, **readable** SHA-256 in C99 — plus a gentle write-up of how
the algorithm actually works, with special attention to the two things people
get wrong: **arbitrary bit-length inputs** and **endianness**.

The compression function is written in the *two-variable, four-step-lookback*
form rather than the usual eight rolling working variables. The textbook round
shuffles `a,b,c,d,e,f,g,h` every step, but six of those eight assignments are
just a conveyor belt — `b,c,d` are older `a`s and `f,g,h` are older `e`s. Only
two words are genuinely computed each round, so the code keeps two little
arrays and indexes four back. See [`doc/sha256.pdf`](doc/sha256.pdf) for the
derivation.

## Layout

```
src/sha256.h        public API
src/sha256.c        the implementation (the interesting part is compress())
test/sha256_test.c  test suite (published vectors + independent cross-check)
doc/sha256.tex      the write-up; `make doc` rebuilds doc/sha256.pdf
doc/sha256.pdf      the built write-up, checked in as the repo's product
doc/refs.bib        bibliography
doc/refs/           local copies of the referenced PDFs (FIPS 180-4, SHAVS, RFC 6234)
Makefile            builds libsha256.a, libsha256.so, the tests, and the doc
```

## Build

```sh
make            # -> libsha256.a, libsha256.so, sha256_test
make check      # build and run the test suite
make memcheck   # run the tests under valgrind
make doc        # rebuild doc/sha256.pdf (needs pdflatex, bibtex, graphviz)
```

Build products land out of tree, in `../_buildoutput/256-sha-gentle/`
(overridable via `BUILD_TARGET_PREFIX`); the working tree holds only source.
The one exception is `doc/sha256.pdf`: `make doc` builds it out of tree too,
then copies the finished PDF back, because the write-up is part of what the
repo ships.

Requires a C99 compiler and `make`. `make memcheck` additionally needs
`valgrind`. The library itself is freestanding C99 with no dependencies beyond
`<stddef.h>` and `<stdint.h>`.

## Using it

```c
#include "sha256.h"

uint8_t digest[SHA256_DIGEST_SIZE];

/* one-shot, whole bytes */
sha256("abc", 3, digest);

/* streaming */
sha256_ctx ctx;
sha256_init(&ctx);
sha256_update(&ctx, part1, len1);
sha256_update(&ctx, part2, len2);
sha256_final(&ctx, digest);

/* arbitrary bit length: feed whole bytes, then a final 1..7-bit tail packed
   into the high bits of `lastbyte' (MSB first) */
sha256_init(&ctx);
sha256_update(&ctx, bytes, nbytes);
sha256_final_bits(&ctx, lastbyte, nbits, digest);   /* nbits in 0..7 */
```

Link with `-L../_buildoutput/256-sha-gentle -lsha256` (static) or against
`../_buildoutput/256-sha-gentle/libsha256.so`.

## Correctness

The tests assert the published FIPS 180-4 / RFC 6234 vectors as hard values,
then cross-check the library against a **second, independent** SHA-256 (written
in the textbook eight-variable form, padding at bit granularity) over every bit
length from 0 to 1100 — most of them *not* multiples of eight, many straddling
the 512-bit block boundary. This is the same shape as the NIST CAVP validation
suites (Known-Answer + bit-oriented + Monte Carlo); see `doc/refs/`.

## License

Public domain / CC0. No warranty. Do whatever you like with it.
