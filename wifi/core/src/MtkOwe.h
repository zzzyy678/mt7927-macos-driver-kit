// SPDX-License-Identifier: ISC
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

// RFC 8110, station side, group 19. Bind each context to one association.
struct mtk_owe { uint8_t private_key[32], public_x[32]; };
int mtk_owe_begin(struct mtk_owe *s, void (*random)(void *,uint8_t *,size_t), void *ctx);
size_t mtk_owe_write_dh(const struct mtk_owe *s, uint8_t *ie, size_t capacity);
// Process a complete association-response IE list and consume the private key.
int mtk_owe_finish(struct mtk_owe *s, const uint8_t *ies, size_t length,
                   uint8_t pmk[32], uint8_t pmkid[16]);
size_t mtk_owe_rsne(uint8_t *ie, size_t capacity);
#ifdef __cplusplus
}
#endif
