/*
 * sha256.h -- a small, portable, readable SHA-256 (FIPS 180-4).
 *
 * Public domain / CC0.  No warranty.
 *
 * This implementation is written for clarity.  Internally the compression
 * function uses the "two-variable, four-step-lookback" form of the round
 * function rather than the usual eight rolling working variables -- see
 * sha256.c and doc/sha256.pdf for the derivation.
 *
 * Two things people trip over are handled explicitly:
 *
 *   1. Arbitrary *bit*-length inputs.  SHA-256 is defined for any message of
 *      length 0 <= L < 2^64 bits, not just whole bytes.  Use
 *      sha256_final_bits() to append a final partial byte of 1..7 bits.
 *
 *   2. Endianness.  SHA-256 is big-endian throughout: the message schedule
 *      reads 32-bit words big-endian, and the digest is emitted big-endian.
 *      This code does the byte shuffling by hand, so it is correct on both
 *      little- and big-endian hosts with no configuration.
 */
#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SHA256_DIGEST_SIZE 32u  /* bytes in a digest (256 bits)            */
#define SHA256_BLOCK_SIZE  64u  /* bytes in a compression block (512 bits) */

typedef struct {
    uint32_t state[8];              /* the eight chaining words H0..H7      */
    uint64_t bitlen;                /* total message length seen, in bits   */
    uint8_t  buf[SHA256_BLOCK_SIZE];/* partial block not yet compressed     */
    size_t   buflen;                /* valid bytes in buf (0..63)           */
} sha256_ctx;

/* Streaming API. */
void sha256_init(sha256_ctx *ctx);
void sha256_update(sha256_ctx *ctx, const void *data, size_t len);
void sha256_final(sha256_ctx *ctx, uint8_t out[SHA256_DIGEST_SIZE]);

/*
 * Finalize a message whose length is not a whole number of bytes.
 *
 * Feed all whole bytes with sha256_update() first, then call this once with
 * the trailing partial byte.  `nbits' is how many high-order bits of
 * `lastbyte' are message bits (0..7); the low (8 - nbits) bits are ignored.
 * nbits == 0 is identical to sha256_final().
 *
 * Bit order matches FIPS 180-4 / RFC 6234: the most significant bit of a
 * byte is the first message bit.
 */
void sha256_final_bits(sha256_ctx *ctx, uint8_t lastbyte, unsigned nbits,
                       uint8_t out[SHA256_DIGEST_SIZE]);

/* One-shot convenience wrapper for whole-byte messages. */
void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* SHA256_H */
