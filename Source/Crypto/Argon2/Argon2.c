#include "Argon2.h"

#include <string.h>

#include "../BLAKE2b/BLAKE2b.h"

#define WORDS   128u
#define SLICES  4u
#define VERSION 0x13u

typedef struct {
    uint64_t w[WORDS];
} block_t;

typedef struct {
    const crypto_argon2_input_t *input;
    block_t *blocks;
    uint32_t total;
    uint32_t lane_length;
    uint32_t segment_length;
} work_t;

typedef struct {
    uint32_t pass;
    uint32_t slice;
    uint32_t lane;
} place_t;

static uint64_t rotate_right(uint64_t value, uint32_t bits)
{
    return value >> bits | value << (64u - bits);
}

static uint64_t blend(uint64_t x, uint64_t y)
{
    return x + y + 2u * (uint64_t)(uint32_t)x * (uint32_t)y;
}

static void mix(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d)
{
    *a = blend(*a, *b);
    *d = rotate_right(*d ^ *a, 32u);
    *c = blend(*c, *d);
    *b = rotate_right(*b ^ *c, 24u);
    *a = blend(*a, *b);
    *d = rotate_right(*d ^ *a, 16u);
    *c = blend(*c, *d);
    *b = rotate_right(*b ^ *c, 63u);
}

static void permute(uint64_t *v, uint32_t pair, uint32_t step)
{
    uint64_t *p[16];
    for (uint32_t i = 0u; i < 8u; ++i) {
        p[2u * i] = &v[pair + i * step];
        p[2u * i + 1u] = &v[pair + i * step + 1u];
    }
    mix(p[0], p[4], p[8], p[12]);
    mix(p[1], p[5], p[9], p[13]);
    mix(p[2], p[6], p[10], p[14]);
    mix(p[3], p[7], p[11], p[15]);
    mix(p[0], p[5], p[10], p[15]);
    mix(p[1], p[6], p[11], p[12]);
    mix(p[2], p[7], p[8], p[13]);
    mix(p[3], p[4], p[9], p[14]);
}

static void fill(const block_t *previous, const block_t *reference, block_t *next, int add)
{
    block_t r;
    block_t keep;
    for (uint32_t i = 0u; i < WORDS; ++i) {
        r.w[i] = previous->w[i] ^ reference->w[i];
        keep.w[i] = add ? r.w[i] ^ next->w[i] : r.w[i];
    }
    for (uint32_t i = 0u; i < 8u; ++i) {
        permute(r.w, i * 16u, 2u);
    }
    for (uint32_t i = 0u; i < 8u; ++i) {
        permute(r.w, i * 2u, 16u);
    }
    for (uint32_t i = 0u; i < WORDS; ++i) {
        next->w[i] = keep.w[i] ^ r.w[i];
    }
}

static void add_number(crypto_blake2b_t *hash, uint32_t value)
{
    const uint8_t bytes[4] = { (uint8_t)value, (uint8_t)(value >> 8), (uint8_t)(value >> 16),
                               (uint8_t)(value >> 24) };
    crypto_blake2b_add(hash, bytes, sizeof(bytes));
}

static void add_text(crypto_blake2b_t *hash, const uint8_t *data, size_t len)
{
    add_number(hash, (uint32_t)len);
    if (len != 0u) {
        crypto_blake2b_add(hash, data, len);
    }
}

static void stretch(const uint8_t *data, size_t len, uint8_t *out, size_t out_len)
{
    crypto_blake2b_t hash;
    uint8_t part[64];
    size_t size = out_len < sizeof(part) ? out_len : sizeof(part);
    crypto_blake2b_start(&hash, size);
    add_number(&hash, (uint32_t)out_len);
    crypto_blake2b_add(&hash, data, len);
    crypto_blake2b_finish(&hash, part);
    while (out_len > sizeof(part)) {
        memcpy(out, part, 32u);
        out += 32u;
        out_len -= 32u;
        size = out_len < sizeof(part) ? out_len : sizeof(part);
        crypto_blake2b_start(&hash, size);
        crypto_blake2b_add(&hash, part, sizeof(part));
        crypto_blake2b_finish(&hash, part);
    }
    memcpy(out, part, size);
    memset(part, 0, sizeof(part));
}

static void load_block(block_t *block, const uint8_t bytes[CRYPTO_ARGON2_BLOCK])
{
    for (uint32_t i = 0u; i < WORDS; ++i) {
        uint64_t value = 0u;
        for (uint32_t b = 0u; b < 8u; ++b) {
            value |= (uint64_t)bytes[i * 8u + b] << (8u * b);
        }
        block->w[i] = value;
    }
}

static void next_addresses(block_t *addresses, block_t *counter)
{
    static const block_t zero;
    counter->w[6]++;
    fill(&zero, counter, addresses, 0);
    fill(&zero, addresses, addresses, 0);
}

static uint32_t choose(const work_t *work, const place_t *at, uint32_t index, uint32_t random,
                       int same_lane)
{
    uint32_t area = at->pass == 0u ? at->slice * work->segment_length
                                   : work->lane_length - work->segment_length;
    if (same_lane) {
        area += index - 1u;
    } else if (index == 0u) {
        area -= 1u;
    }
    const uint64_t squared = (uint64_t)random * random >> 32;
    const uint32_t back = area - 1u - (uint32_t)((uint64_t)area * squared >> 32);
    const uint32_t start = at->pass == 0u || at->slice == SLICES - 1u
                               ? 0u
                               : (at->slice + 1u) * work->segment_length;
    return (uint32_t)(((uint64_t)start + back) % work->lane_length);
}

static void fill_segment(const work_t *work, const place_t *at)
{
    const crypto_argon2_input_t *const input = work->input;
    const int fixed_order = input->type == CRYPTO_ARGON2I ||
                            (at->pass == 0u && at->slice < SLICES / 2u);
    block_t addresses;
    block_t counter;
    memset(&counter, 0, sizeof(counter));
    counter.w[0] = at->pass;
    counter.w[1] = at->lane;
    counter.w[2] = at->slice;
    counter.w[3] = work->total;
    counter.w[4] = input->passes;
    counter.w[5] = input->type;

    const uint32_t first = at->pass == 0u && at->slice == 0u ? 2u : 0u;
    if (fixed_order && first != 0u) {
        next_addresses(&addresses, &counter);
    }
    block_t *const lane = &work->blocks[(size_t)at->lane * work->lane_length];
    for (uint32_t i = first; i < work->segment_length; ++i) {
        const uint32_t current = at->slice * work->segment_length + i;
        const block_t *const previous = &lane[current == 0u ? work->lane_length - 1u : current - 1u];
        if (fixed_order && i % WORDS == 0u) {
            next_addresses(&addresses, &counter);
        }
        const uint64_t random = fixed_order ? addresses.w[i % WORDS] : previous->w[0];
        const uint32_t other = at->pass == 0u && at->slice == 0u
                                   ? at->lane
                                   : (uint32_t)((random >> 32) % input->lanes);
        const uint32_t from = choose(work, at, i, (uint32_t)random, other == at->lane);
        fill(previous, &work->blocks[(size_t)other * work->lane_length + from], &lane[current],
             at->pass != 0u);
    }
}

static void start_lanes(const work_t *work, size_t out_len)
{
    const crypto_argon2_input_t *const input = work->input;
    crypto_blake2b_t hash;
    uint8_t seed[72];
    uint8_t bytes[CRYPTO_ARGON2_BLOCK];
    crypto_blake2b_start(&hash, 64u);
    add_number(&hash, input->lanes);
    add_number(&hash, (uint32_t)out_len);
    add_number(&hash, input->memory_kib);
    add_number(&hash, input->passes);
    add_number(&hash, VERSION);
    add_number(&hash, input->type);
    add_text(&hash, input->password, input->password_len);
    add_text(&hash, input->salt, input->salt_len);
    add_text(&hash, input->secret, input->secret_len);
    add_text(&hash, input->extra, input->extra_len);
    crypto_blake2b_finish(&hash, seed);
    memset(&seed[64], 0, 8u);
    for (uint32_t lane = 0u; lane < input->lanes; ++lane) {
        for (uint32_t i = 0u; i < 4u; ++i) {
            seed[68u + i] = (uint8_t)(lane >> (8u * i));
        }
        for (uint32_t i = 0u; i < 2u; ++i) {
            seed[64] = (uint8_t)i;
            stretch(seed, sizeof(seed), bytes, sizeof(bytes));
            load_block(&work->blocks[(size_t)lane * work->lane_length + i], bytes);
        }
    }
    memset(seed, 0, sizeof(seed));
    memset(bytes, 0, sizeof(bytes));
}

static void finish(const work_t *work, uint8_t *out, size_t out_len)
{
    uint8_t bytes[CRYPTO_ARGON2_BLOCK];
    for (uint32_t i = 0u; i < WORDS; ++i) {
        uint64_t value = 0u;
        for (uint32_t lane = 1u; lane <= work->input->lanes; ++lane) {
            value ^= work->blocks[(size_t)lane * work->lane_length - 1u].w[i];
        }
        for (uint32_t b = 0u; b < 8u; ++b) {
            bytes[i * 8u + b] = (uint8_t)(value >> (8u * b));
        }
    }
    stretch(bytes, sizeof(bytes), out, out_len);
    memset(bytes, 0, sizeof(bytes));
}

int crypto_argon2(const crypto_argon2_input_t *input, void *memory, size_t memory_bytes,
                  uint8_t *out, size_t out_len)
{
    if (input == NULL || memory == NULL || out == NULL || out_len < 4u || input->lanes == 0u ||
        input->lanes > 0xFFFFFFu || input->passes == 0u ||
        input->memory_kib / 8u < input->lanes || ((uintptr_t)memory & 7u) != 0u ||
        (input->type != CRYPTO_ARGON2I && input->type != CRYPTO_ARGON2ID)) {
        return -1;
    }
    work_t work = { .input = input, .blocks = (block_t *)memory };
    work.segment_length = input->memory_kib / (SLICES * input->lanes);
    work.lane_length = work.segment_length * SLICES;
    work.total = work.lane_length * input->lanes;
    if ((uint64_t)work.total * CRYPTO_ARGON2_BLOCK > memory_bytes) {
        return -1;
    }
    start_lanes(&work, out_len);
    place_t at;
    for (at.pass = 0u; at.pass < input->passes; ++at.pass) {
        for (at.slice = 0u; at.slice < SLICES; ++at.slice) {
            for (at.lane = 0u; at.lane < input->lanes; ++at.lane) {
                fill_segment(&work, &at);
            }
        }
    }
    finish(&work, out, out_len);
    memset(memory, 0, (size_t)work.total * CRYPTO_ARGON2_BLOCK);
    return 0;
}
