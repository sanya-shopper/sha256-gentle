/*
 * sha256.c -- SHA-256 (FIPS 180-4), written to be read.
 *
 * Public domain / CC0.  No warranty.
 *
 * The interesting part of this file is the compression function.  The
 * textbook description keeps eight working variables a,b,c,d,e,f,g,h and,
 * every round, shuffles them:
 *
 *     T1 = h + Sigma1(e) + Ch(e,f,g) + K[t] + W[t]
 *     T2 = Sigma0(a) + Maj(a,b,c)
 *     h=g; g=f; f=e; e=d+T1; d=c; c=b; b=a; a=T1+T2;
 *
 * But look closely: six of those eight assignments are just a conveyor belt.
 * b,c,d are simply older values of a, and f,g,h are older values of e.  Only
 * two words are genuinely *computed* each round -- the new a and the new e.
 *
 * If we write a_t for the value of `a' after round t (and e_t likewise), the
 * shuffles collapse into two recurrences with a four-step lookback:
 *
 *     T1  = e_{t-4} + Sigma1(e_{t-1}) + Ch(e_{t-1}, e_{t-2}, e_{t-3}) + K[t] + W[t]
 *     T2  = Sigma0(a_{t-1}) + Maj(a_{t-1}, a_{t-2}, a_{t-3})
 *     e_t = a_{t-4} + T1
 *     a_t = T1 + T2
 *
 *   (b,c,d = a_{t-1}, a_{t-2}, a_{t-3};  h = e_{t-4};  f,g = e_{t-1}, e_{t-2}.)
 *
 * The eight incoming chaining words seed the four-deep history of each
 * sequence, and the eight outgoing words are just the last four of each:
 *
 *     a_{-1..-4} = H0,H1,H2,H3     e_{-1..-4} = H4,H5,H6,H7
 *     out a,b,c,d = a_63,a_62,a_61,a_60   out e,f,g,h = e_63,e_62,e_61,e_60
 *
 * That is the whole trick.  We keep two little arrays and index four back.
 */

#include "sha256.h"

/* ---- the six bit functions from FIPS 180-4 sec. 4.1.2 ------------------ */

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SHR(x, n)  ((x) >> (n))

#define BSIG0(x) (ROTR(x, 2)  ^ ROTR(x, 13) ^ ROTR(x, 22))  /* Sigma0 */
#define BSIG1(x) (ROTR(x, 6)  ^ ROTR(x, 11) ^ ROTR(x, 25))  /* Sigma1 */
#define SSIG0(x) (ROTR(x, 7)  ^ ROTR(x, 18) ^ SHR(x, 3))    /* sigma0 */
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ SHR(x, 10))   /* sigma1 */

#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

/* First 32 bits of the fractional parts of the cube roots of the first 64
 * primes -- the round constants (FIPS 180-4 sec. 4.2.2). */
static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

/* First 32 bits of the fractional parts of the square roots of the first 8
 * primes -- the initial hash value (FIPS 180-4 sec. 5.3.3). */
static const uint32_t H0[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

/* ---- the compression function ------------------------------------------ */

static void sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t W[64];
    int t;

    /* Message schedule.  Words are read big-endian (sec. 6.2).  Doing the
     * shifts by hand keeps this correct regardless of host endianness. */
    for (t = 0; t < 16; t++) {
        W[t] = (uint32_t)block[4 * t + 0] << 24
             | (uint32_t)block[4 * t + 1] << 16
             | (uint32_t)block[4 * t + 2] <<  8
             | (uint32_t)block[4 * t + 3];
    }
    for (t = 16; t < 64; t++) {
        W[t] = SSIG1(W[t - 2]) + W[t - 7] + SSIG0(W[t - 15]) + W[t - 16];
    }

    /* Two rolling sequences, each with a four-deep history.  Index [i+4]
     * holds value _i, so a[0..3] are a_{-4..-1} and a[4+t] is a_t. */
    uint32_t a[68], e[68];
    a[3] = state[0]; a[2] = state[1]; a[1] = state[2]; a[0] = state[3];
    e[3] = state[4]; e[2] = state[5]; e[1] = state[6]; e[0] = state[7];

    for (t = 0; t < 64; t++) {
        uint32_t *A = a + 4 + t;   /* A[0]=a_t, A[-1]=a_{t-1}, ..., A[-4]=a_{t-4} */
        uint32_t *E = e + 4 + t;

        uint32_t T1 = E[-4] + BSIG1(E[-1]) + CH(E[-1], E[-2], E[-3]) + K[t] + W[t];
        uint32_t T2 = BSIG0(A[-1]) + MAJ(A[-1], A[-2], A[-3]);

        E[0] = A[-4] + T1;   /* new e  (was: e = d + T1) */
        A[0] = T1 + T2;      /* new a  (was: a = T1 + T2) */
    }

    /* The outgoing eight words are the last four of each sequence. */
    {
        uint32_t *A = a + 4 + 63, *E = e + 4 + 63;
        state[0] += A[ 0]; state[1] += A[-1]; state[2] += A[-2]; state[3] += A[-3];
        state[4] += E[ 0]; state[5] += E[-1]; state[6] += E[-2]; state[7] += E[-3];
    }
}

/* ---- streaming API ----------------------------------------------------- */

void sha256_init(sha256_ctx *ctx)
{
    int i;
    for (i = 0; i < 8; i++)
        ctx->state[i] = H0[i];
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

void sha256_update(sha256_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    ctx->bitlen += (uint64_t)len * 8u;

    /* Top off a partially filled block first. */
    if (ctx->buflen > 0) {
        while (len > 0 && ctx->buflen < SHA256_BLOCK_SIZE) {
            ctx->buf[ctx->buflen++] = *p++;
            len--;
        }
        if (ctx->buflen == SHA256_BLOCK_SIZE) {
            sha256_compress(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }

    /* Compress whole blocks straight from the caller's buffer. */
    while (len >= SHA256_BLOCK_SIZE) {
        sha256_compress(ctx->state, p);
        p   += SHA256_BLOCK_SIZE;
        len -= SHA256_BLOCK_SIZE;
    }

    /* Stash the remainder. */
    while (len > 0) {
        ctx->buf[ctx->buflen++] = *p++;
        len--;
    }
}

/*
 * Shared tail for both finalizers.  Precondition: the terminating '1' bit has
 * just been written as the top bit(s) of buf[buflen-1], and ctx->bitlen holds
 * the true message length in bits (not counting that pad bit).  We then append
 * zero bits up to the 56-byte mark and the 64-bit big-endian length.
 */
static void sha256_finish(sha256_ctx *ctx, uint8_t out[SHA256_DIGEST_SIZE])
{
    uint64_t bits = ctx->bitlen;
    int i;

    /* If the '1' bit landed past byte 56 there is no room for the length in
     * this block: zero-fill and compress, then start a fresh block. */
    if (ctx->buflen > 56) {
        while (ctx->buflen < SHA256_BLOCK_SIZE)
            ctx->buf[ctx->buflen++] = 0;
        sha256_compress(ctx->state, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56)
        ctx->buf[ctx->buflen++] = 0;

    /* 64-bit message length, big-endian (sec. 5.1.1). */
    for (i = 0; i < 8; i++)
        ctx->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_compress(ctx->state, ctx->buf);

    /* Emit the digest big-endian (sec. 6.2.2). */
    for (i = 0; i < 8; i++) {
        out[4 * i + 0] = (uint8_t)(ctx->state[i] >> 24);
        out[4 * i + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[4 * i + 2] = (uint8_t)(ctx->state[i] >>  8);
        out[4 * i + 3] = (uint8_t)(ctx->state[i]);
    }
}

void sha256_final(sha256_ctx *ctx, uint8_t out[SHA256_DIGEST_SIZE])
{
    ctx->buf[ctx->buflen++] = 0x80;  /* a 1 bit followed by seven 0 bits */
    sha256_finish(ctx, out);
}

void sha256_final_bits(sha256_ctx *ctx, uint8_t lastbyte, unsigned nbits,
                       uint8_t out[SHA256_DIGEST_SIZE])
{
    /* masks[n] keeps the top n bits of the partial byte; mark[n] is the
     * terminating '1' bit that immediately follows them.  (Cf. RFC 6234.) */
    static const uint8_t masks[8] = {0x00,0x80,0xc0,0xe0,0xf0,0xf8,0xfc,0xfe};
    static const uint8_t mark[8]  = {0x80,0x40,0x20,0x10,0x08,0x04,0x02,0x01};

    if (nbits == 0) {           /* whole-byte message after all */
        sha256_final(ctx, out);
        return;
    }
    /* nbits is 1..7; anything else is caller error -- clamp defensively. */
    nbits &= 7u;

    ctx->bitlen += nbits;
    ctx->buf[ctx->buflen++] = (uint8_t)((lastbyte & masks[nbits]) | mark[nbits]);
    sha256_finish(ctx, out);
}

void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE])
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}
