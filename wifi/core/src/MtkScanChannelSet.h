// SPDX-License-Identifier: ISC
#ifndef MTK_SCAN_CHANNEL_SET_H
#define MTK_SCAN_CHANNEL_SET_H
#include <stdint.h>

// Band 1/2 are the firmware's ordinary 2.4/5 GHz bands. Never infer a band
// from a primary number (a six GHz BSS can have the same number).
struct mtk_scan_channel_set {
    uint8_t bits[2][32];
};
static inline int mtk_scan_add(struct mtk_scan_channel_set *s, unsigned band, unsigned channel) {
    if (band < 1 || band > 2 || !channel || channel > 255) return 0;
    s->bits[band - 1][channel >> 3] |= (uint8_t)(1u << (channel & 7));
    return 1;
}
static inline int mtk_scan_has(const struct mtk_scan_channel_set *s, unsigned band, unsigned channel) {
    return band >= 1 && band <= 2 && channel && channel <= 255 &&
           (s->bits[band - 1][channel >> 3] & (1u << (channel & 7)));
}
static inline int mtk_scan_contains(const struct mtk_scan_channel_set *domain, const struct mtk_scan_channel_set *request) {
    unsigned any = 0;
    for (unsigned b = 0; b < 2; ++b) for (unsigned i = 0; i < 32; ++i) {
        const unsigned want = request->bits[b][i];
        if (want & ~domain->bits[b][i]) return 0;
        any |= want;
    }
    return any != 0;
}
#endif
