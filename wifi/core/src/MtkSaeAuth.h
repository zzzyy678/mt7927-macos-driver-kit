// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

// Single-link ordinary SAE H2E, group 19, no password identifier.
enum mtk_sae_step {
    MTK_SAE_IGNORE, MTK_SAE_SEND_COMMIT, MTK_SAE_SEND_CONFIRM,
    MTK_SAE_RESEND_BOTH, MTK_SAE_ACCEPT, MTK_SAE_REJECT
};
enum mtk_sae_phase { MTK_SAE_IDLE, MTK_SAE_COMMITTED, MTK_SAE_CONFIRMING, MTK_SAE_ACCEPTED };

struct mtk_sae_auth {
    enum mtk_sae_phase phase;
    uint8_t sta[6], ap[6];
    uint8_t own[96], peer[96], pwe[64], nonce[32], kck[32];
    uint8_t pmk[32], pmkid[16];
    uint8_t token[254], token_len;
    uint16_t send_confirm, received_confirm;
};

// PT is a credential bound to SSID and password. Protect it like the password.
int mtk_sae_password_token(uint8_t pt[64], const uint8_t *password, size_t password_len,
                           const uint8_t *ssid, size_t ssid_len);
void mtk_sae_clear(struct mtk_sae_auth *s);
int mtk_sae_begin(struct mtk_sae_auth *s, const uint8_t pt[64], const uint8_t sta[6],
                  const uint8_t ap[6], void (*random)(void *, uint8_t *, size_t), void *ctx);
// Incoming full 3-address management MPDU without FCS. Caller reassembles no fragments.
enum mtk_sae_step mtk_sae_receive(struct mtk_sae_auth *s, const uint8_t *frame, size_t length);
// Produce an 802.11 authentication body, excluding the 24-byte MAC header.
// Max 361 bytes for commit, 40 bytes for confirm. Use the same commit on retry.
size_t mtk_sae_write_commit(const struct mtk_sae_auth *s, uint8_t *body, size_t capacity);
size_t mtk_sae_write_confirm(struct mtk_sae_auth *s, uint8_t *body, size_t capacity);
int mtk_sae_get_keys(const struct mtk_sae_auth *s, uint8_t pmk[32], uint8_t pmkid[16]);

#ifdef __cplusplus
}
#endif
