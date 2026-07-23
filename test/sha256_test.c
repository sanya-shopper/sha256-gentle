/*
 * sha256_test.c -- correctness tests for the sha256 library.
 *
 * Two independent layers of checking:
 *
 *   1. Hard-coded published test vectors (FIPS 180-4 examples and the
 *      classic one-million-'a' vector; see doc/refs and refs.bib).
 *
 *   2. A *second*, deliberately different SHA-256 written from scratch in
 *      this file: it uses the textbook eight-variable round (not the
 *      library's two-variable lookback form) and pads the message at bit
 *      granularity in a plain byte buffer.  We then check the library and
 *      the reference agree over a wide sweep of byte- AND bit-lengths,
 *      including many that are not multiples of eight and that straddle the
 *      512-bit block boundary.  A bug shared by both formulations would have
 *      to be a bug in the SHA-256 spec itself.
 *
 * Public domain / CC0.  No warranty.
 */

#include "sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===================================================================== */
/*  Independent reference implementation (textbook 8-variable form)      */
/* ===================================================================== */

#define R_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define R_SHR(x, n)  ((x) >> (n))
#define R_S0(x) (R_ROTR(x, 2)  ^ R_ROTR(x, 13) ^ R_ROTR(x, 22))
#define R_S1(x) (R_ROTR(x, 6)  ^ R_ROTR(x, 11) ^ R_ROTR(x, 25))
#define R_s0(x) (R_ROTR(x, 7)  ^ R_ROTR(x, 18) ^ R_SHR(x, 3))
#define R_s1(x) (R_ROTR(x, 17) ^ R_ROTR(x, 19) ^ R_SHR(x, 10))
#define R_CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define R_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

static const uint32_t RK[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,
    0x923f82a4u,0xab1c5ed5u,0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
    0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,0xe49b69c1u,0xefbe4786u,
    0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,
    0x06ca6351u,0x14292967u,0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
    0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,0xa2bfe8a1u,0xa81a664bu,
    0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,
    0x5b9cca4fu,0x682e6ff3u,0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
    0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static void ref_block(uint32_t H[8], const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, h;
    int t;
    for (t = 0; t < 16; t++)
        w[t] = (uint32_t)p[4*t]<<24 | (uint32_t)p[4*t+1]<<16
             | (uint32_t)p[4*t+2]<<8 | (uint32_t)p[4*t+3];
    for (t = 16; t < 64; t++)
        w[t] = R_s1(w[t-2]) + w[t-7] + R_s0(w[t-15]) + w[t-16];

    a=H[0]; b=H[1]; c=H[2]; d=H[3]; e=H[4]; f=H[5]; g=H[6]; h=H[7];
    for (t = 0; t < 64; t++) {
        uint32_t t1 = h + R_S1(e) + R_CH(e,f,g) + RK[t] + w[t];
        uint32_t t2 = R_S0(a) + R_MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
}

/* Hash the first `nbits' bits of msg (MSB-first) the slow, obvious way:
 * build the entire padded message in a heap buffer, then compress it. */
static void ref_sha256_bits(const uint8_t *msg, uint64_t nbits, uint8_t out[32])
{
    static const uint32_t IV[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint32_t H[8];
    uint64_t total_bits, i;
    size_t nbytes;
    uint8_t *pad;
    int j;

    /* total padded length: message + one '1' bit + 64-bit length, rounded
     * up to a whole number of 512-bit blocks. */
    total_bits = nbits + 1 + 64;
    total_bits = ((total_bits + 511) / 512) * 512;
    nbytes = (size_t)(total_bits / 8);
    pad = (uint8_t *)calloc(nbytes, 1);
    if (!pad) { fprintf(stderr, "OOM\n"); exit(2); }

    /* copy the message bits one at a time (independent of the library) */
    for (i = 0; i < nbits; i++) {
        uint8_t bit = (uint8_t)((msg[i >> 3] >> (7 - (i & 7))) & 1u);
        if (bit) pad[i >> 3] |= (uint8_t)(1u << (7 - (i & 7)));
    }
    /* the terminating '1' bit at position nbits */
    pad[nbits >> 3] |= (uint8_t)(1u << (7 - (nbits & 7)));
    /* 64-bit big-endian length in the final eight bytes */
    for (j = 0; j < 8; j++)
        pad[nbytes - 8 + j] = (uint8_t)(nbits >> (56 - 8 * j));

    memcpy(H, IV, sizeof H);
    for (i = 0; i < nbytes; i += 64)
        ref_block(H, pad + i);
    free(pad);

    for (j = 0; j < 8; j++) {
        out[4*j+0] = (uint8_t)(H[j] >> 24);
        out[4*j+1] = (uint8_t)(H[j] >> 16);
        out[4*j+2] = (uint8_t)(H[j] >>  8);
        out[4*j+3] = (uint8_t)(H[j]);
    }
}

/* ===================================================================== */
/*  Helpers                                                              */
/* ===================================================================== */

static int g_fail = 0;

static void hex(const uint8_t *d, char *s)
{
    static const char *x = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) { s[2*i] = x[d[i]>>4]; s[2*i+1] = x[d[i]&15]; }
    s[64] = 0;
}

static void expect(const char *what, const uint8_t *got, const char *want_hex)
{
    char g[65];
    hex(got, g);
    if (strcmp(g, want_hex) != 0) {
        printf("  FAIL %-28s\n        got  %s\n        want %s\n", what, g, want_hex);
        g_fail++;
    } else {
        printf("  ok   %-28s %s\n", what, g);
    }
}

/* Deterministic byte generator (a tiny LCG) so runs are reproducible. */
static uint8_t lcg_byte(uint32_t *st)
{
    *st = *st * 1103515245u + 12345u;
    return (uint8_t)(*st >> 16);
}

/* ===================================================================== */
/*  Tests                                                                */
/* ===================================================================== */

static void test_known_vectors(void)
{
    uint8_t d[32];
    char *big;
    size_t i;

    printf("Published test vectors (FIPS 180-4 / classic):\n");

    sha256("", 0, d);
    expect("empty string", d,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    sha256("abc", 3, d);
    expect("\"abc\"", d,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, d);
    expect("448-bit two-block msg", d,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    big = (char *)malloc(1000000);
    memset(big, 'a', 1000000);
    sha256(big, 1000000, d);
    expect("one million 'a'", d,
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    free(big);

    /* Whole-byte agreement with the independent reference. */
    for (i = 0; i < 200; i++) {
        uint8_t msg[300], a[32], b[32];
        uint32_t st = (uint32_t)(i * 2654435761u + 1u);
        size_t n = i, k;
        for (k = 0; k < n; k++) msg[k] = lcg_byte(&st);
        sha256(msg, n, a);
        ref_sha256_bits(msg, (uint64_t)n * 8, b);
        if (memcmp(a, b, 32) != 0) {
            printf("  FAIL byte-length %zu disagrees with reference\n", n);
            g_fail++;
        }
    }
    printf("  ok   library == reference for byte-lengths 0..199\n");
}

/* The point of the exercise: arbitrary bit lengths, most not multiples of 8. */
static void test_bit_lengths(void)
{
    uint64_t nbits;
    int mismatches = 0, cases = 0;

    printf("Arbitrary bit-length sweep (0..1100 bits, incl. non-byte lengths):\n");

    for (nbits = 0; nbits <= 1100; nbits++) {
        uint8_t msg[200], lib[32], ref[32];
        uint32_t st = (uint32_t)(nbits * 40503u + 7u);
        size_t full = (size_t)(nbits / 8);
        unsigned rem = (unsigned)(nbits % 8);
        size_t need = full + (rem ? 1 : 0), k;
        sha256_ctx ctx;

        for (k = 0; k < need; k++) msg[k] = lcg_byte(&st);

        /* library path */
        sha256_init(&ctx);
        sha256_update(&ctx, msg, full);
        if (rem) sha256_final_bits(&ctx, msg[full], rem, lib);
        else     sha256_final(&ctx, lib);

        /* independent reference */
        ref_sha256_bits(msg, nbits, ref);

        cases++;
        if (memcmp(lib, ref, 32) != 0) {
            if (mismatches < 8)
                printf("  FAIL nbits=%llu (rem=%u)\n",
                       (unsigned long long)nbits, rem);
            mismatches++;
            g_fail++;
        }
    }
    if (mismatches == 0)
        printf("  ok   %d bit-lengths matched the reference exactly\n", cases);
    else
        printf("  FAIL %d of %d bit-lengths disagreed\n", mismatches, cases);

    /* A couple of explicit non-8-multiple spot checks vs. the reference, so
     * the intent is visible even to a skimming reader. */
    {
        uint8_t m[2] = { 0xB8, 0x00 };   /* bits 1,0,1,1,1 = 0xB8 top-5 */
        uint8_t a[32], b[32];
        sha256_ctx ctx;
        sha256_init(&ctx);
        sha256_final_bits(&ctx, m[0], 5, a);   /* 5-bit message */
        ref_sha256_bits(m, 5, b);
        if (memcmp(a, b, 32) == 0) printf("  ok   5-bit message path\n");
        else { printf("  FAIL 5-bit message path\n"); g_fail++; }

        sha256_init(&ctx);
        sha256_update(&ctx, m, 1);
        sha256_final_bits(&ctx, m[1], 3, a);   /* 11-bit message */
        ref_sha256_bits(m, 11, b);
        if (memcmp(a, b, 32) == 0) printf("  ok   11-bit message path\n");
        else { printf("  FAIL 11-bit message path\n"); g_fail++; }
    }
}

/* Streaming in odd-sized chunks must equal the one-shot result. */
static void test_incremental(void)
{
    static const size_t chunks[] = {1, 7, 13, 55, 64, 65, 127, 128};
    uint8_t msg[4096], one[32], inc[32];
    uint32_t st = 0xC0FFEEu;
    size_t i, c, off;

    printf("Incremental / chunked update:\n");
    for (i = 0; i < sizeof msg; i++) msg[i] = lcg_byte(&st);
    sha256(msg, sizeof msg, one);

    for (c = 0; c < sizeof(chunks)/sizeof(chunks[0]); c++) {
        sha256_ctx ctx;
        size_t step = chunks[c];
        sha256_init(&ctx);
        for (off = 0; off < sizeof msg; off += step) {
            size_t n = (off + step <= sizeof msg) ? step : sizeof msg - off;
            sha256_update(&ctx, msg + off, n);
        }
        sha256_final(&ctx, inc);
        if (memcmp(one, inc, 32) != 0) {
            printf("  FAIL chunk size %zu\n", step);
            g_fail++;
        }
    }
    if (g_fail == 0) printf("  ok   all chunk sizes match the one-shot hash\n");
}

int main(void)
{
    printf("=== sha256 test suite ===\n\n");
    test_known_vectors();
    printf("\n");
    test_bit_lengths();
    printf("\n");
    test_incremental();
    printf("\n");

    if (g_fail == 0) {
        printf("ALL TESTS PASSED\n");
        return 0;
    }
    printf("%d CHECK(S) FAILED\n", g_fail);
    return 1;
}
