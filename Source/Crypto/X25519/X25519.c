#include "X25519.h"
#include <string.h>

#define X25519_LIMBS 5

static const uint64_t P[5] = {
    0xFFFFFFFFFFFFFFED, 0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
    0x7FFFFFFFFFFFFFFF
};

static const uint64_t P_INV[5] = { 19, 0, 0, 0, 0 };

static const uint8_t BASE_POINT[32] = { 9 };

static void fe_copy(uint64_t *r, const uint64_t *a)
{
    for (int i = 0; i < X25519_LIMBS; ++i) r[i] = a[i];
}

static void fe_zero(uint64_t *r)
{
    for (int i = 0; i < X25519_LIMBS; ++i) r[i] = 0;
}

static void fe_add(uint64_t *r, const uint64_t *a, const uint64_t *b)
{
    uint64_t carry = 0;
    for (int i = 0; i < X25519_LIMBS; ++i) {
        __uint128_t sum = (__uint128_t)a[i] + b[i] + carry;
        r[i] = (uint64_t)sum;
        carry = (uint64_t)(sum >> 64);
    }
    carry = 19 * carry;
    r[0] += carry;
    carry = r[0] < carry ? 1 : 0;
    for (int i = 1; i < X25519_LIMBS; ++i) {
        r[i] += carry;
        carry = r[i] < carry ? 1 : 0;
    }
}

static void fe_sub(uint64_t *r, const uint64_t *a, const uint64_t *b)
{
    uint64_t borrow = 0;
    for (int i = 0; i < X25519_LIMBS; ++i) {
        uint64_t diff = a[i] - b[i] - borrow;
        borrow = (diff > a[i]) ? 1 : 0;
        r[i] = diff;
    }

    __uint128_t carry_adj = (__uint128_t)borrow * 19;
    r[0] += (uint64_t)carry_adj;
    carry_adj >>= 64;
    for (int i = 1; i < X25519_LIMBS; ++i) {
        r[i] += (uint64_t)carry_adj;
        carry_adj >>= 64;
    }
}

static void fe_mul(uint64_t *r, const uint64_t *a, const uint64_t *b)
{
    uint64_t product[10] = {0};

    for (int i = 0; i < X25519_LIMBS; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < X25519_LIMBS; ++j) {
            __uint128_t prod = (__uint128_t)a[i] * b[j] + product[i + j] + carry;
            product[i + j] = (uint64_t)prod;
            carry = (uint64_t)(prod >> 64);
        }
        product[i + X25519_LIMBS] += carry;
    }

    uint64_t carry = 0;
    for (int i = 0; i < X25519_LIMBS; ++i) {
        __uint128_t sum = (__uint128_t)product[i] + carry;
        for (int j = 5; j < 10; ++j) {
            sum += (__uint128_t)product[j] * (j == i + 5 ? 19ULL : (j == i + 5 + 5 ? 0 : 0));
        }

    }

    uint64_t t[5] = {0};
    uint64_t c = 0;
    for (int i = 0; i < 5; ++i) {
        __uint128_t sum = (__uint128_t)product[i] + product[i + 5] * 19ULL + c;
        t[i] = (uint64_t)sum;
        c = (uint64_t)(sum >> 64);
    }

    if (c) {
        __uint128_t sum = (__uint128_t)t[0] + c * 19;
        t[0] = (uint64_t)sum;
        c = (uint64_t)(sum >> 64);
        for (int i = 1; i < 5 && c; ++i) {
            t[i] += c;
            c = t[i] < (uint64_t)c ? 1 : 0;
        }
    }

    int ge = 1;
    for (int i = 4; i >= 0; --i) {
        if (t[i] > P[i]) break;
        if (t[i] < P[i]) { ge = 0; break; }
    }
    if (ge) {
        uint64_t borrow = 0;
        for (int i = 0; i < 5; ++i) {
            uint64_t d = t[i] - P[i] - borrow;
            borrow = (d > t[i]) ? 1 : 0;
            t[i] = d;
        }
    }

    for (int i = 0; i < X25519_LIMBS; ++i) r[i] = t[i];
}

static void fe_sqr(uint64_t *r, const uint64_t *a)
{
    fe_mul(r, a, a);
}

static void fe_neg(uint64_t *r, const uint64_t *a)
{
    uint64_t borrow = 0;
    for (int i = 0; i < X25519_LIMBS; ++i) {
        uint64_t d = P[i] - a[i] - borrow;
        borrow = (d > P[i]) ? 1 : 0;
        r[i] = d;
    }
}

static void fe_one(uint64_t *r)
{
    fe_zero(r);
    r[0] = 1;
}

static void fe_mul121666(uint64_t *r, const uint64_t *a)
{
    uint64_t product[6] = {0};
    __uint128_t carry = 0;
    for (int i = 0; i < X25519_LIMBS; ++i) {
        __uint128_t prod = (__uint128_t)a[i] * 121666ULL + carry;
        product[i] = (uint64_t)prod;
        carry = prod >> 64;
    }
    product[5] = (uint64_t)carry;

    uint64_t t[5];
    __uint128_t sum = (__uint128_t)product[0] + product[5] * 19ULL;
    t[0] = (uint64_t)sum;
    carry = sum >> 64;
    for (int i = 1; i < 5; ++i) {
        sum = (__uint128_t)product[i] + carry;
        t[i] = (uint64_t)sum;
        carry = sum >> 64;
    }

    if (carry) {
        __uint128_t s = (__uint128_t)t[0] + carry * 19;
        t[0] = (uint64_t)s;
        carry = s >> 64;
        for (int i = 1; i < 5 && carry; ++i) {
            t[i] += (uint64_t)carry;
            carry = t[i] < (uint64_t)carry ? 1 : 0;
        }
    }

    for (int i = 0; i < 5; ++i) r[i] = t[i];
}

static void fe_inv(uint64_t *r, const uint64_t *a)
{
    uint64_t t[5], result[5];
    fe_copy(result, a);

    fe_sqr(result, a);
    fe_mul(result, result, a);
    fe_sqr(result, result);
    fe_mul(result, result, a);
    for (int i = 0; i < 4; ++i) {
        fe_sqr(result, result);
    }

    fe_copy(t, a);

    static const uint64_t exp[5] = {
        0xFFFFFFFFFFFFFFEB, 0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
        0x7FFFFFFFFFFFFFFF
    };

    fe_one(result);

    for (int bit = 254; bit >= 0; --bit) {
        fe_sqr(result, result);
        int limb = bit / 64;
        int b = bit % 64;
        if ((exp[limb] >> b) & 1) {
            fe_mul(result, result, t);
        }
    }

    fe_copy(r, result);
}

static void fe_from_bytes(uint64_t *r, const uint8_t *b)
{
    fe_zero(r);
    for (int i = 0; i < 32; ++i) {
        int limb = i / 8;
        int shift = (i % 8) * 8;
        r[limb] |= (uint64_t)b[i] << shift;
    }
}

static void fe_to_bytes(uint8_t *b, const uint64_t *a)
{
    for (int i = 0; i < 32; ++i) {
        int limb = i / 8;
        int shift = (i % 8) * 8;
        b[i] = (uint8_t)(a[limb] >> shift);
    }
}

static void clamp_scalar(uint8_t scalar[32])
{
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

static void monty_ladder(uint64_t *x2, uint64_t *z2, uint64_t *x3, uint64_t *z3,
                         const uint64_t *xm, const uint64_t *diff)
{

    uint64_t a[5], b[5], c[5], d[5], e[5], f[5];

    fe_add(a, x2, z2);

    fe_sub(b, x2, z2);

    fe_sqr(a, a);

    fe_sqr(b, b);

    fe_add(c, x3, z3);

    fe_sub(d, x3, z3);

    fe_sub(e, a, b);

    fe_mul(c, d, a);

    fe_mul(d, c, b);

    fe_add(x3, c, d);
    fe_sqr(x3, x3);

    fe_sub(z3, c, d);
    fe_sqr(z3, z3);
    fe_mul(z3, z3, xm);

    fe_mul(x2, a, b);

    fe_mul121666(f, e);

    fe_sub(f, f, e);
    fe_add(f, a, f);
    fe_mul(z2, e, f);
}

void crypto_x25519_scalar_mult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t e[32];
    memcpy(e, scalar, 32);
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;

    uint64_t x1[5], x2[5], z2[5], x3[5], z3[5];
    fe_from_bytes(x1, point);

    fe_one(x2);
    fe_zero(z2);
    fe_copy(x3, x1);
    fe_one(z3);

    int swap = 0;

    for (int i = 254; i >= 0; --i) {
        int bit = (e[i / 8] >> (i % 8)) & 1;
        int swap_this = bit ^ swap;
        swap = bit;

        if (swap_this) {
            for (int j = 0; j < 5; ++j) {
                uint64_t tx = x2[j]; x2[j] = x3[j]; x3[j] = tx;
                uint64_t tz = z2[j]; z2[j] = z3[j]; z3[j] = tz;
            }
        }

        monty_ladder(x2, z2, x3, z3, x1, NULL);

        if (swap_this) {
            for (int j = 0; j < 5; ++j) {
                uint64_t tx = x2[j]; x2[j] = x3[j]; x3[j] = tx;
                uint64_t tz = z2[j]; z2[j] = z3[j]; z3[j] = tz;
            }
        }
    }

    if (swap) {
        for (int j = 0; j < 5; ++j) {
            uint64_t tx = x2[j]; x2[j] = x3[j]; x3[j] = tx;
            uint64_t tz = z2[j]; z2[j] = z3[j]; z3[j] = tz;
        }
    }

    uint64_t z2_inv[5];
    fe_inv(z2_inv, z2);

    uint64_t result[5];
    fe_mul(result, x2, z2_inv);

    fe_to_bytes(out, result);
}

extern void crypto_csprng_generate(uint8_t *out, size_t len);

void crypto_x25519_generate_keypair(uint8_t private_key[32], uint8_t public_key[32])
{
    crypto_csprng_generate(private_key, 32);
    clamp_scalar(private_key);
    crypto_x25519_scalar_mult(public_key, private_key, BASE_POINT);
}

int crypto_x25519_shared_secret(const uint8_t private_key[32], const uint8_t peer_public[32],
                                uint8_t shared_secret[32])
{
    uint8_t clamped[32];
    memcpy(clamped, private_key, 32);
    clamp_scalar(clamped);
    crypto_x25519_scalar_mult(shared_secret, clamped, peer_public);
    memset(clamped, 0, 32);

    int all_zero = 1;
    for (int i = 0; i < 32; ++i) {
        if (shared_secret[i] != 0) { all_zero = 0; break; }
    }
    if (all_zero) return -1;

    return 0;
}
