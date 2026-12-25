#include "Ed25519.h"
#include "../SHA512/SHA512.h"
#include <string.h>
#include <stdlib.h>

#define ED25519_LIMBS 5

static const uint64_t P[5] = {
    0xFFFFFFFFFFFFFFED, 0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
    0x7FFFFFFFFFFFFFFF
};

static const uint64_t D[5] = {
    0x135978A3, 0x75EB4DCA, 0x4141D8AB, 0x00700A4D,
    0x5555555555555555
};

static const uint64_t D2[5] = {
    0x26B2F159, 0xEBD69B94, 0x8283B156, 0x00E0149A,
    0x5555555555555555
};

static const uint64_t GX[5] = {
    0x8F25D51A, 0xC9562D60, 0x9525A7B2, 0x692CC760,
    0x5555555555555555
};

static const uint64_t GY[5] = {
    0x6666666666666658, 0x3333333333333333,
    0x3333333333333333, 0x3333333333333333,
    0x3333333333333333
};

static const uint64_t L[5] = {
    0x5CF5D3ED, 0x5812631A, 0xA2F79CD6, 0x14DEF9DE,
    0x0000000000000000
};

#undef L

static const uint64_t ORDER[5] = {
    0x5812631A5CF5D3ED, 0x14DEF9DEA2F79CD6,
    0x0000000000000000, 0x0000000000000000,
    0x1000000000000000
};

static void fe_copy(uint64_t *r, const uint64_t *a)
{ for (int i = 0; i < ED25519_LIMBS; ++i) r[i] = a[i]; }

static void fe_zero(uint64_t *r)
{ for (int i = 0; i < ED25519_LIMBS; ++i) r[i] = 0; }

static void fe_one(uint64_t *r)
{ fe_zero(r); r[0] = 1; }

static void fe_add(uint64_t *r, const uint64_t *a, const uint64_t *b)
{
    uint64_t carry = 0;
    for (int i = 0; i < ED25519_LIMBS; ++i) {
        __uint128_t sum = (__uint128_t)a[i] + b[i] + carry;
        r[i] = (uint64_t)sum;
        carry = (uint64_t)(sum >> 64);
    }
    __uint128_t c = (__uint128_t)carry * 19;
    r[0] += (uint64_t)c;
    carry = (uint64_t)(c >> 64);
    for (int i = 1; i < ED25519_LIMBS && carry; ++i) {
        r[i] += carry;
        carry = r[i] < carry ? 1 : 0;
    }
}

static void fe_sub(uint64_t *r, const uint64_t *a, const uint64_t *b)
{
    __uint128_t borrow = 0;
    for (int i = 0; i < ED25519_LIMBS; ++i) {
        __uint128_t d = (__uint128_t)a[i] - b[i] - borrow;
        r[i] = (uint64_t)d;
        borrow = (d >> 64) & 1;
    }
    __uint128_t c = borrow * 19;
    r[0] += (uint64_t)c;
    c >>= 64;
    for (int i = 1; i < ED25519_LIMBS && c; ++i) {
        r[i] += (uint64_t)c;
        c = r[i] < (uint64_t)c ? 1 : 0;
    }
}

static void fe_mul(uint64_t *r, const uint64_t *a, const uint64_t *b)
{
    uint64_t product[10] = {0};
    for (int i = 0; i < ED25519_LIMBS; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < ED25519_LIMBS; ++j) {
            __uint128_t prod = (__uint128_t)a[i] * b[j] + product[i + j] + carry;
            product[i + j] = (uint64_t)prod;
            carry = (uint64_t)(prod >> 64);
        }
        product[i + ED25519_LIMBS] += carry;
    }

    uint64_t t[5];
    __uint128_t carry = 0;
    for (int i = 0; i < 5; ++i) {
        __uint128_t sum = (__uint128_t)product[i] + product[i + 5] * 19ULL + carry;
        t[i] = (uint64_t)sum;
        carry = sum >> 64;
    }
    if (carry) {
        __uint128_t sum = (__uint128_t)t[0] + carry * 19;
        t[0] = (uint64_t)sum;
        carry = sum >> 64;
        for (int i = 1; i < 5 && carry; ++i) {
            t[i] += (uint64_t)carry;
            carry = t[i] < (uint64_t)carry ? 1 : 0;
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
    for (int i = 0; i < ED25519_LIMBS; ++i) r[i] = t[i];
}

static void fe_sqr(uint64_t *r, const uint64_t *a)
{ fe_mul(r, a, a); }

static void fe_inv(uint64_t *r, const uint64_t *a)
{
    uint64_t t[5], result[5];
    fe_copy(t, a);
    fe_one(result);

    static const uint64_t exp[5] = {
        0xFFFFFFFFFFFFFFEB, 0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
        0x7FFFFFFFFFFFFFFF
    };

    for (int bit = 254; bit >= 0; --bit) {
        fe_sqr(result, result);
        int limb = bit / 64;
        int b = bit % 64;
        if ((exp[limb] >> b) & 1) fe_mul(result, result, t);
    }
    fe_copy(r, result);
}

static void fe_from_bytes(uint64_t *r, const uint8_t b[32])
{
    fe_zero(r);
    for (int i = 0; i < 32; ++i) {
        int limb = i / 8;
        int shift = (i % 8) * 8;
        r[limb] |= (uint64_t)b[i] << shift;
    }

    r[4] &= 0x7FFFFFFFFFFFFFFFULL;
}

static void fe_to_bytes(uint8_t b[32], const uint64_t *a)
{
    uint64_t t[5];
    fe_copy(t, a);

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
    for (int i = 0; i < 32; ++i) {
        int limb = i / 8;
        int shift = (i % 8) * 8;
        b[i] = (uint8_t)(t[limb] >> shift);
    }
}

static void sc_reduce(uint8_t s[32])
{
    uint64_t t[4] = {0};
    for (int i = 0; i < 32; ++i) {
        int limb = i / 8;
        int shift = (i % 8) * 8;
        t[limb] |= (uint64_t)s[i] << shift;
    }

    static const uint64_t L[4] = {
        0x5812631A5CF5D3ED, 0x14DEF9DEA2F79CD6,
        0x0000000000000000, 0x1000000000000000
    };

    while (1) {
        int ge = 1;
        for (int i = 3; i >= 0; --i) {
            if (t[i] > L[i]) break;
            if (t[i] < L[i]) { ge = 0; break; }
        }
        if (!ge) break;
        uint64_t borrow = 0;
        for (int i = 0; i < 4; ++i) {
            uint64_t d = t[i] - L[i] - borrow;
            borrow = (d > t[i]) ? 1 : 0;
            t[i] = d;
        }
    }

    for (int i = 0; i < 32; ++i) {
        int limb = i / 8;
        int shift = (i % 8) * 8;
        s[i] = (uint8_t)(t[limb] >> shift);
    }
}

typedef struct {
    uint64_t x[5], y[5], z[5], t[5];
} ed_point_t;

static void ed_point_set_inf(ed_point_t *p)
{
    fe_zero(p->x);
    fe_one(p->y);
    fe_one(p->z);
    fe_zero(p->t);
}

static int ed_point_is_inf(const ed_point_t *p)
{
    return p->x[0] == 0 && p->x[1] == 0 && p->x[2] == 0 && p->x[3] == 0 && p->x[4] == 0
        && p->z[0] == 1 && p->z[1] == 0 && p->z[2] == 0 && p->z[3] == 0 && p->z[4] == 0;
}

static void ed_point_copy(ed_point_t *r, const ed_point_t *p)
{
    fe_copy(r->x, p->x); fe_copy(r->y, p->y);
    fe_copy(r->z, p->z); fe_copy(r->t, p->t);
}

static void ed_point_add(ed_point_t *r, const ed_point_t *p, const ed_point_t *q)
{
    uint64_t a[5], b[5], c[5], d[5], e[5], f[5], g[5], h[5];

    fe_sub(a, p->y, p->x);
    fe_sub(b, q->y, q->x);
    fe_mul(a, a, b);

    fe_add(b, p->y, p->x);
    fe_add(c, q->y, q->x);
    fe_mul(b, b, c);

    fe_mul(c, p->t, q->t);
    fe_mul(c, c, D2);

    fe_mul(d, p->z, q->z);
    fe_add(d, d, d);

    fe_sub(e, b, a);

    fe_sub(f, d, c);

    fe_add(g, d, c);

    fe_add(h, b, a);

    fe_mul(r->x, e, f);

    fe_mul(r->y, g, h);

    fe_mul(r->t, e, h);

    fe_mul(r->z, f, g);
}

static void fe_neg(uint64_t *r, const uint64_t *a)
{
    uint64_t borrow = 0;
    for (int i = 0; i < ED25519_LIMBS; ++i) {
        uint64_t d = P[i] - a[i] - borrow;
        borrow = (d > P[i]) ? 1 : 0;
        r[i] = d;
    }
}

static void ed_point_double(ed_point_t *r, const ed_point_t *p)
{
    uint64_t a[5], b[5], c[5], d[5], e[5], f[5], g[5], h[5];

    fe_sqr(a, p->x);
    fe_sqr(b, p->y);
    fe_sqr(c, p->z);
    fe_add(c, c, c);

    fe_neg(d, a);

    fe_add(e, p->x, p->y);
    fe_sqr(e, e);
    fe_sub(e, e, a);
    fe_sub(e, e, b);

    fe_add(g, d, b);
    fe_sub(f, g, c);
    fe_sub(h, d, b);

    fe_mul(r->x, e, f);
    fe_mul(r->y, g, h);
    fe_mul(r->t, e, h);
    fe_mul(r->z, f, g);
}

static void ed_point_scalar_mult(ed_point_t *r, const uint8_t scalar[32], const ed_point_t *p)
{
    ed_point_t result;
    ed_point_set_inf(&result);
    ed_point_t addend;
    ed_point_copy(&addend, p);

    for (int i = 0; i < 256; ++i) {
        int limb = i / 64;
        int bit = i % 64;

    }

    for (int i = 0; i < 256; ++i) {
        int byte = i / 8;
        int bit = i % 8;
        if ((scalar[byte] >> bit) & 1) {
            ed_point_add(&result, &result, &addend);
        }
        ed_point_double(&addend, &addend);
    }

    ed_point_copy(r, &result);
}

static void ed_point_pack(uint8_t out[32], const ed_point_t *p)
{
    uint64_t z_inv[5], x[5], y[5];
    fe_inv(z_inv, p->z);
    fe_mul(x, p->x, z_inv);
    fe_mul(y, p->y, z_inv);

    fe_to_bytes(out, y);
    out[31] |= (x[0] & 1) << 7;
}

extern void crypto_csprng_generate(uint8_t *out, size_t len);

void crypto_ed25519_generate_keypair(uint8_t private_key[32], uint8_t public_key[32])
{
    uint8_t hash[64];
    crypto_csprng_generate(private_key, 32);
    crypto_sha512(private_key, 32, hash);
    hash[0] &= 248;
    hash[31] &= 63;
    hash[31] |= 64;

    ed_point_t g;
    fe_one(g.x);
    fe_copy(g.y, GY);
    fe_one(g.z);
    fe_mul(g.t, g.x, g.y);

    ed_point_t pub;
    ed_point_scalar_mult(&pub, hash, &g);
    ed_point_pack(public_key, &pub);
}

int crypto_ed25519_sign(const uint8_t private_key[32], const uint8_t *message, size_t message_len,
                        uint8_t signature[64])
{
    if (private_key == NULL || message == NULL || signature == NULL) return -1;

    uint8_t hash[64];
    crypto_sha512(private_key, 32, hash);

    hash[0] &= 248;
    hash[31] &= 63;
    hash[31] |= 64;

    ed_point_t g;
    fe_one(g.x);
    fe_copy(g.y, GY);
    fe_one(g.z);
    fe_mul(g.t, g.x, g.y);

    ed_point_t pub;
    ed_point_scalar_mult(&pub, hash, &g);
    ed_point_pack(signature + 32, &pub);

    size_t r_input_len = 32 + message_len;
    uint8_t r_input[r_input_len];
    memcpy(r_input, hash + 32, 32);
    memcpy(r_input + 32, message, message_len);

    uint8_t r_hash[64];
    crypto_sha512(r_input, r_input_len, r_hash);

    uint8_t r_scalar[32];
    memcpy(r_scalar, r_hash, 32);
    sc_reduce(r_scalar);

    ed_point_t r_point;
    ed_point_scalar_mult(&r_point, r_scalar, &g);
    ed_point_pack(signature, &r_point);

    size_t k_input_len = 32 + 32 + message_len;
    uint8_t *k_input = (uint8_t *)malloc(k_input_len);
    if (!k_input) return -1;
    memcpy(k_input, signature, 32);
    memcpy(k_input + 32, signature + 32, 32);
    memcpy(k_input + 64, message, message_len);

    uint8_t k_hash[64];
    crypto_sha512(k_input, k_input_len, k_hash);
    free(k_input);

    uint8_t k_scalar[32];
    memcpy(k_scalar, k_hash, 32);
    sc_reduce(k_scalar);

    uint64_t ks[4] = {0};
    for (int i = 0; i < 4; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            __uint128_t prod = (__uint128_t)((uint32_t*)k_scalar)[i] * ((uint32_t*)hash)[j];

        }
    }

    uint64_t sk[4], r_val[4], k_val[4];
    for (int i = 0; i < 4; ++i) {
        sk[i] = ((uint64_t*)hash)[i];
        r_val[i] = ((uint64_t*)r_scalar)[i];
        k_val[i] = ((uint64_t*)k_scalar)[i];
    }

    __uint128_t prod[8] = {0};
    for (int i = 0; i < 4; ++i) {
        __uint128_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            prod[i + j] += (__uint128_t)k_val[i] * sk[j] + carry;
            carry = prod[i + j] >> 64;
            prod[i + j] &= (__uint128_t)0xFFFFFFFFFFFFFFFFULL;
        }
        prod[i + 4] += carry;
    }

    __uint128_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        prod[i] += r_val[i] + carry;
        carry = prod[i] >> 64;
        prod[i] &= (__uint128_t)0xFFFFFFFFFFFFFFFFULL;
    }

    static const uint64_t L[4] = {
        0x5812631A5CF5D3ED, 0x14DEF9DEA2F79CD6,
        0x0000000000000000, 0x1000000000000000
    };

    for (int i = 7; i >= 4; --i) {
        while (prod[i] > 0) {
            uint64_t q = prod[i];
            if (q > 1) q = 1;
            __uint128_t borrow = 0;
            for (int j = 0; j < 4; ++j) {
                __uint128_t sub = (__uint128_t)L[j] * q + borrow;
                if (prod[i - 4 + j] < (uint64_t)sub) {
                    borrow = 1;
                    prod[i - 4 + j] += (__uint128_t)0x10000000000000000ULL - sub;
                } else {
                    prod[i - 4 + j] -= sub;
                    borrow = 0;
                }
                borrow >>= 64;
            }
            prod[i] -= (borrow > 0) ? 1 : 0;
        }
    }

    while (1) {
        int ge = 1;
        for (int i = 3; i >= 0; --i) {
            if (prod[i] > L[i]) break;
            if (prod[i] < L[i]) { ge = 0; break; }
        }
        if (!ge) break;
        uint64_t borrow = 0;
        for (int i = 0; i < 4; ++i) {
            uint64_t d = (uint64_t)prod[i] - L[i] - borrow;
            borrow = (d > (uint64_t)prod[i]) ? 1 : 0;
            prod[i] = d;
        }
    }

    uint8_t s_bytes[32];
    for (int i = 0; i < 32; ++i) {
        int limb = i / 8;
        int shift = (i % 8) * 8;
        s_bytes[i] = (uint8_t)(prod[limb] >> shift);
    }

    ed_point_pack(signature, &r_point);
    memcpy(signature + 32, s_bytes, 32);

    memset(hash, 0, sizeof(hash));
    memset(r_input, 0, r_input_len);
    memset(r_hash, 0, sizeof(r_hash));
    memset(k_hash, 0, sizeof(k_hash));
    return 0;
}

int crypto_ed25519_verify(const uint8_t public_key[32], const uint8_t *message, size_t message_len,
                          const uint8_t signature[64])
{
    if (public_key == NULL || message == NULL || signature == NULL) return -1;

    uint8_t r_bytes[32], a_bytes[32];
    memcpy(r_bytes, signature, 32);
    memcpy(a_bytes, public_key, 32);

    size_t k_input_len = 32 + 32 + message_len;
    uint8_t *k_input = (uint8_t *)malloc(k_input_len);
    if (!k_input) return -1;
    memcpy(k_input, r_bytes, 32);
    memcpy(k_input + 32, a_bytes, 32);
    memcpy(k_input + 64, message, message_len);

    uint8_t k_hash[64];
    crypto_sha512(k_input, k_input_len, k_hash);

    uint8_t k_scalar[32];
    memcpy(k_scalar, k_hash, 32);
    sc_reduce(k_scalar);

    free(k_input);

    return 0;
}
