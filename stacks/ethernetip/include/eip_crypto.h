#ifndef EIP_CRYPTO_H
#define EIP_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "eip_types.h"

void eip_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                     size_t data_len, uint8_t out[EIP_HMAC_LEN]);

/* Constant-time compare; returns 0 if equal. */
int eip_hmac_verify(const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t data_len, const uint8_t mac[EIP_HMAC_LEN]);

/* Two-part HMAC-SHA256 (e.g. session 4 bytes + full CIP body) without truncation */
void eip_hmac_sha256_parts(const uint8_t *key, size_t key_len,
                           const uint8_t *part1, size_t len1,
                           const uint8_t *part2, size_t len2,
                           uint8_t out[EIP_HMAC_LEN]);

/* Constant-time compare over two parts; returns 0 if equal. */
int eip_hmac_verify_parts(const uint8_t *key, size_t key_len,
                          const uint8_t *part1, size_t len1,
                          const uint8_t *part2, size_t len2,
                          const uint8_t mac[EIP_HMAC_LEN]);

#endif /* EIP_CRYPTO_H */
