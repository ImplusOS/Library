#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t state[8];
    uint64_t length;
    uint8_t  block[128];
    size_t   filled;
    size_t   out_len;
} crypto_blake2b_t;

void crypto_blake2b_start(crypto_blake2b_t *hash, size_t out_len);
void crypto_blake2b_add(crypto_blake2b_t *hash, const void *data, size_t len);
void crypto_blake2b_finish(crypto_blake2b_t *hash, uint8_t *out);

#ifdef __cplusplus
}
#endif
