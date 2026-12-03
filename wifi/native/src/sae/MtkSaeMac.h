// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <stddef.h>

struct sha256_state {
    uint64_t length;
    uint32_t state[8], curlen;
    uint8_t buf[64];
};

struct mtk_sae_hmac {
    struct sha256_state sha;
    uint8_t outer[64];
};
void mtk_sha256(const uint8_t *data, size_t length, uint8_t digest[32]);
void mtk_sae_hmac_init(struct mtk_sae_hmac *ctx, const uint8_t *key, size_t length);
void mtk_sae_hmac_update(struct mtk_sae_hmac *ctx, const uint8_t *data, size_t length);
void mtk_sae_hmac_final(uint8_t digest[32], struct mtk_sae_hmac *ctx);
void mtk_sae_kdf(const uint8_t *key, size_t key_len, const uint8_t *label, size_t label_len,
                 const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len);

struct mtk_sae_span { const uint8_t *data; size_t len; };
void mtk_sae_cmacv(const uint8_t key[16], const struct mtk_sae_span *spans, size_t count, uint8_t mic[16]);
void mtk_sae_cmac(const uint8_t key[16], const uint8_t *data, size_t len, uint8_t mic[16]);

void mtk_rsn_micv(int owe, const uint8_t key[16], const struct mtk_sae_span *spans, size_t count, uint8_t mic[16]);
