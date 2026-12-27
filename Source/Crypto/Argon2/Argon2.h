#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CRYPTO_ARGON2I      1u
#define CRYPTO_ARGON2ID     2u
#define CRYPTO_ARGON2_BLOCK 1024u

typedef struct {
    uint32_t       type;
    uint32_t       passes;
    uint32_t       memory_kib;
    uint32_t       lanes;
    const uint8_t *password;
    size_t         password_len;
    const uint8_t *salt;
    size_t         salt_len;
    const uint8_t *secret;
    size_t         secret_len;
    const uint8_t *extra;
    size_t         extra_len;
} crypto_argon2_input_t;

int crypto_argon2(const crypto_argon2_input_t *input, void *memory, size_t memory_bytes,
                  uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif
