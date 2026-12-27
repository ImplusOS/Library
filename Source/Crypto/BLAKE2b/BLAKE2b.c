#include "BLAKE2b.h"

#include <string.h>

#define BLOCK_BYTES 128u
#define ROUNDS      12u

static const uint64_t INITIAL[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

static const uint8_t ORDER[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
};

static uint64_t rotate_right(uint64_t value, uint32_t bits)
{
    return value >> bits | value << (64u - bits);
}

static uint64_t load_word(const uint8_t *bytes)
{
    uint64_t value = 0u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        value |= (uint64_t)bytes[i] << (8u * i);
    }
    return value;
}

static void mix(uint64_t v[16], uint32_t a, uint32_t b, uint32_t c, uint32_t d,
                uint64_t x, uint64_t y)
{
    v[a] += v[b] + x;
    v[d] = rotate_right(v[d] ^ v[a], 32u);
    v[c] += v[d];
    v[b] = rotate_right(v[b] ^ v[c], 24u);
    v[a] += v[b] + y;
    v[d] = rotate_right(v[d] ^ v[a], 16u);
    v[c] += v[d];
    v[b] = rotate_right(v[b] ^ v[c], 63u);
}

static void compress(crypto_blake2b_t *hash, const uint8_t *block, int last)
{
    uint64_t v[16];
    uint64_t m[16];
    for (uint32_t i = 0u; i < 16u; ++i) {
        m[i] = load_word(&block[i * 8u]);
    }
    memcpy(v, hash->state, sizeof(hash->state));
    memcpy(&v[8], INITIAL, sizeof(INITIAL));
    v[12] ^= hash->length;
    if (last) {
        v[14] = ~v[14];
    }
    for (uint32_t round = 0u; round < ROUNDS; ++round) {
        const uint8_t *const s = ORDER[round % 10u];
        mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (uint32_t i = 0u; i < 8u; ++i) {
        hash->state[i] ^= v[i] ^ v[i + 8u];
    }
}

void crypto_blake2b_start(crypto_blake2b_t *hash, size_t out_len)
{
    memset(hash, 0, sizeof(*hash));
    memcpy(hash->state, INITIAL, sizeof(INITIAL));
    hash->state[0] ^= 0x01010000u ^ (uint64_t)out_len;
    hash->out_len = out_len;
}

void crypto_blake2b_add(crypto_blake2b_t *hash, const void *data, size_t len)
{
    const uint8_t *from = (const uint8_t *)data;
    while (len != 0u) {
        if (hash->filled == BLOCK_BYTES) {
            hash->length += BLOCK_BYTES;
            compress(hash, hash->block, 0);
            hash->filled = 0u;
        }
        size_t part = BLOCK_BYTES - hash->filled;
        if (part > len) {
            part = len;
        }
        memcpy(&hash->block[hash->filled], from, part);
        hash->filled += part;
        from += part;
        len -= part;
    }
}

void crypto_blake2b_finish(crypto_blake2b_t *hash, uint8_t *out)
{
    hash->length += hash->filled;
    memset(&hash->block[hash->filled], 0, BLOCK_BYTES - hash->filled);
    compress(hash, hash->block, 1);
    for (size_t i = 0u; i < hash->out_len; ++i) {
        out[i] = (uint8_t)(hash->state[i / 8u] >> (8u * (i % 8u)));
    }
    memset(hash, 0, sizeof(*hash));
}
