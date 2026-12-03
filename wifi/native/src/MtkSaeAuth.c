// SPDX-License-Identifier: ISC
#include "MtkSaeAuth.h"
#include "MtkCrypto.h"
#include "sae/MtkSaeGroup19.h"
#include "sae/MtkSaeMac.h"
#include <string.h>

static uint16_t read_le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

int mtk_sae_password_token(uint8_t pt[64], const uint8_t *password, size_t password_len,
                           const uint8_t *ssid, size_t ssid_len) {
    return ieee80211_sae_password_to_pt(pt, password, password_len, ssid, ssid_len);
}

void mtk_sae_clear(struct mtk_sae_auth *s) { mtk_zero(s, sizeof(*s)); }

int mtk_sae_begin(struct mtk_sae_auth *s, const uint8_t pt[64], const uint8_t sta[6],
                  const uint8_t ap[6], void (*random)(void *, uint8_t *, size_t), void *ctx) {
    if (!s) return -1;
    mtk_sae_clear(s);
    if (!pt || !sta || !ap || !random || (sta[0] & 1) || (ap[0] & 1) || !memcmp(sta, ap, 6)) return -1;
    if (ieee80211_sae_derive_password_elem(s->pwe, pt, sta, ap) ||
        ieee80211_sae_derive_commit_elem(s->own, s->own + 32, s->own + 64, s->nonce, s->pwe, random, ctx)) {
        mtk_sae_clear(s);
        return -1;
    }
    memcpy(s->sta, sta, 6);
    memcpy(s->ap, ap, 6);
    s->phase = MTK_SAE_COMMITTED;
    return 0;
}

size_t mtk_sae_write_commit(const struct mtk_sae_auth *s, uint8_t *body, size_t capacity) {
    if (!s || !body || (s->phase != MTK_SAE_COMMITTED && s->phase != MTK_SAE_CONFIRMING)) return 0;
    const size_t length = 104u + (s->token_len ? 3u + s->token_len : 0u);
    if (capacity < length) return 0;
    static const uint8_t header[] = {3, 0, 1, 0, 126, 0, 19, 0};
    memcpy(body, header, sizeof(header));
    memcpy(body + 8, s->own, sizeof(s->own));
    if (s->token_len) {
        body[104] = 255; body[105] = 1 + s->token_len; body[106] = 93;
        memcpy(body + 107, s->token, s->token_len);
    }
    return length;
}

size_t mtk_sae_write_confirm(struct mtk_sae_auth *s, uint8_t *body, size_t capacity) {
    if (!s || !body || capacity < 40 || (s->phase != MTK_SAE_CONFIRMING && s->phase != MTK_SAE_ACCEPTED))
        return 0;
    if (s->phase == MTK_SAE_CONFIRMING && s->send_confirm >= 0xfffe) return 0;
    static const uint8_t header[] = {3, 0, 2, 0, 0, 0};
    memcpy(body, header, sizeof(header));
    if (s->phase == MTK_SAE_CONFIRMING) ++s->send_confirm;
    body[6] = (uint8_t)s->send_confirm;
    body[7] = (uint8_t)(s->send_confirm >> 8);
    struct mtk_sae_hmac hmac;
    mtk_sae_hmac_init(&hmac, s->kck, 32);
    mtk_sae_hmac_update(&hmac, body + 6, 2);
    mtk_sae_hmac_update(&hmac, s->own, sizeof(s->own));
    mtk_sae_hmac_update(&hmac, s->peer, sizeof(s->peer));
    mtk_sae_hmac_final(body + 8, &hmac);
    return 40;
}

static enum mtk_sae_step process_commit(struct mtk_sae_auth *s, const uint8_t *data, size_t length) {
    // This profile offers mandatory group 19 first. A peer extension needs
    // explicit negotiation and handling in the H2E transcript.
    if (length != 98 || read_le16(data) != 19) return MTK_SAE_IGNORE;
    if (s->phase == MTK_SAE_CONFIRMING)
        return !memcmp(s->peer, data + 2, 96) ? MTK_SAE_RESEND_BOTH : MTK_SAE_IGNORE;
    const uint8_t *scalar, *x, *y;
    uint8_t secret[32] = {0};
    if (ieee80211_sae_verify_commit_elem(&scalar, &x, &y, data, length, s->own, s->own + 32, s->own + 64))
        return MTK_SAE_IGNORE;
    int fail = ieee80211_sae_derive_shared_secret(secret, scalar, x, y, s->pwe, s->nonce) ||
               ieee80211_sae_derive_secret_keys(s->kck, s->pmk, s->pmkid, secret, s->own, scalar);
    mtk_zero(secret, sizeof(secret));
    if (fail) return MTK_SAE_IGNORE;
    memcpy(s->peer, data + 2, sizeof(s->peer));
    mtk_zero(s->nonce, sizeof(s->nonce));
    mtk_zero(s->pwe, sizeof(s->pwe));
    s->phase = MTK_SAE_CONFIRMING;
    return MTK_SAE_SEND_CONFIRM;
}

enum mtk_sae_step mtk_sae_receive(struct mtk_sae_auth *s, const uint8_t *f, size_t length) {
    if (!s || !f || s->phase == MTK_SAE_IDLE || length < 30 ||
        f[0] != 0xb0 || (f[1] & 0xc7) || (f[22] & 15) || memcmp(f + 4, s->sta, 6) ||
        memcmp(f + 10, s->ap, 6) || memcmp(f + 16, s->ap, 6) || read_le16(f + 24) != 3)
        return MTK_SAE_IGNORE;
    const uint16_t seq = read_le16(f + 26), status = read_le16(f + 28);
    const uint8_t *data = f + 30;
    length -= 30;
    if (seq == 1 && status == 76 && s->phase == MTK_SAE_COMMITTED) {
        if (length < 6 || read_le16(data) != 19 || data[2] != 255 || data[3] < 2 ||
            length != (size_t)4 + data[3] || data[4] != 93) return MTK_SAE_IGNORE;
        s->token_len = data[3] - 1;
        memcpy(s->token, data + 5, s->token_len);
        return MTK_SAE_SEND_COMMIT;
    }
    if (seq == 1 && status == 126 && s->phase != MTK_SAE_ACCEPTED)
        return process_commit(s, data, length);
    if (seq == 2 && status == 0 && s->send_confirm &&
        (s->phase == MTK_SAE_CONFIRMING || s->phase == MTK_SAE_ACCEPTED)) {
        if (length != 34 || !read_le16(data) ||
            (s->phase == MTK_SAE_ACCEPTED && (read_le16(data) <= s->received_confirm || read_le16(data) == 0xffff)) ||
            ieee80211_sae_verify_confirm(data, length, s->kck, s->own, s->own + 32, s->own + 64,
                                         s->peer, s->peer + 32, s->peer + 64)) return MTK_SAE_IGNORE;
        s->received_confirm = read_le16(data);
        if (s->phase == MTK_SAE_ACCEPTED) return MTK_SAE_SEND_CONFIRM;
        s->phase = MTK_SAE_ACCEPTED;
        s->send_confirm = 0xffff;
        mtk_zero(s->token, sizeof(s->token));
        s->token_len = 0;
        return MTK_SAE_ACCEPT;
    }
    if (status && status != 126 && ((seq == 1 && s->phase == MTK_SAE_COMMITTED) ||
                                   (seq == 2 && s->phase == MTK_SAE_CONFIRMING))) {
        mtk_sae_clear(s);
        return MTK_SAE_REJECT;
    }
    return MTK_SAE_IGNORE;
}

int mtk_sae_get_keys(const struct mtk_sae_auth *s, uint8_t pmk[32], uint8_t pmkid[16]) {
    if (!s || !pmk || !pmkid || s->phase != MTK_SAE_ACCEPTED) return -1;
    memcpy(pmk, s->pmk, 32);
    memcpy(pmkid, s->pmkid, 16);
    return 0;
}
