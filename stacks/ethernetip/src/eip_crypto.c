#include "eip_crypto.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#include <openssl/params.h>
#endif
#include <stdlib.h>
#include <string.h>

void eip_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                     size_t data_len, uint8_t out[EIP_HMAC_LEN])
{
    unsigned int out_len = EIP_HMAC_LEN;
    HMAC(EVP_sha256(), key, (int)key_len, data, data_len, out, &out_len);
}

int eip_hmac_verify(const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t data_len, const uint8_t mac[EIP_HMAC_LEN])
{
    uint8_t calc[EIP_HMAC_LEN];
    eip_hmac_sha256(key, key_len, data, data_len, calc);
    uint8_t diff = 0;
    for (int i = 0; i < EIP_HMAC_LEN; i++) {
        diff |= (uint8_t)(calc[i] ^ mac[i]);
    }
    return diff == 0 ? 0 : -1;
}

void eip_hmac_sha256_parts(const uint8_t *key, size_t key_len,
                           const uint8_t *part1, size_t len1,
                           const uint8_t *part2, size_t len2,
                           uint8_t out[EIP_HMAC_LEN])
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (mac) {
        EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
        if (ctx) {
            OSSL_PARAM params[2];
            params[0] = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
            params[1] = OSSL_PARAM_construct_end();
            if (EVP_MAC_init(ctx, key, key_len, params) == 1) {
                if (part1 && len1) {
                    EVP_MAC_update(ctx, part1, len1);
                }
                if (part2 && len2) {
                    EVP_MAC_update(ctx, part2, len2);
                }
                size_t out_len = EIP_HMAC_LEN;
                EVP_MAC_final(ctx, out, &out_len, EIP_HMAC_LEN);
                EVP_MAC_CTX_free(ctx);
                EVP_MAC_free(mac);
                return;
            }
            EVP_MAC_CTX_free(ctx);
        }
        EVP_MAC_free(mac);
    }
#endif
    /* Fallback: dynamic or stack buffer concatenation */
    size_t total = len1 + len2;
    uint8_t stack_buf[1024];
    uint8_t *buf = stack_buf;
    if (total > sizeof(stack_buf)) {
        buf = malloc(total);
    }
    if (buf) {
        if (part1 && len1) {
            memcpy(buf, part1, len1);
        }
        if (part2 && len2) {
            memcpy(buf + len1, part2, len2);
        }
        eip_hmac_sha256(key, key_len, buf, total, out);
        if (buf != stack_buf) {
            free(buf);
        }
    } else {
        memset(out, 0, EIP_HMAC_LEN);
    }
}

int eip_hmac_verify_parts(const uint8_t *key, size_t key_len,
                          const uint8_t *part1, size_t len1,
                          const uint8_t *part2, size_t len2,
                          const uint8_t mac[EIP_HMAC_LEN])
{
    uint8_t calc[EIP_HMAC_LEN];
    eip_hmac_sha256_parts(key, key_len, part1, len1, part2, len2, calc);
    uint8_t diff = 0;
    for (int i = 0; i < EIP_HMAC_LEN; i++) {
        diff |= (uint8_t)(calc[i] ^ mac[i]);
    }
    return diff == 0 ? 0 : -1;
}
