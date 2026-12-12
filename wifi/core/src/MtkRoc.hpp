// SPDX-License-Identifier: ISC
// UNI_ROC_ABORT wire layout, shared by infrastructure and AWDL callers.
// Reference: mt76 mt7925/mcu.c mt7925_mcu_abort_roc(): 4 reserved bytes,
// then a 12-byte TLV {le16 tag, le16 len, bss_idx, tokenid, dbdcband, rsv[5]}.
// This builder establishes wire layout only, not firmware acceptance or recovery.
#ifndef MTK_ROC_HPP
#define MTK_ROC_HPP
#include <stdint.h>

static inline void mtkRocBuildAbort(uint8_t (&out)[16], uint8_t bss, uint8_t token) {
    for (unsigned i = 0; i < sizeof(out); ++i) out[i] = 0;
    out[4] = 1;                  // UNI_ROC_ABORT, little endian
    out[6] = 12;                 // TLV length, excluding the reserved command header
    out[8] = bss;
    out[9] = token;
    out[10] = 0xff;              // BAND_AUTO
}

static inline bool mtkRocResultOk(const uint8_t *reply, unsigned length) {
    return length == 52 && reply[36] == 1 && reply[44] == 0x27 && !reply[45] &&
           !reply[48] && !reply[49] && !reply[50] && !reply[51];
}

// MT6639 CNM privilege width is distinct from the operating-channel index and
// BSS RLM. A nonzero SCO distinguishes 40 MHz from 20 MHz in wire code 0.
// Our contiguous HE channel operations support at most 160 MHz.
static inline uint8_t mtkSixRocWidth(uint8_t linkWidth) {
    switch (linkWidth) {
    case 0: case 1: return 0;
    case 2: return 1;
    case 3: return 2;
    default: return 0xff;
    }
}

static inline uint8_t mtkSixRocSco(uint8_t channel, uint8_t linkWidth) {
    return linkWidth ? (((channel - 1) / 4) & 1 ? 3 : 1) : 0;
}

// Track only a fresh infrastructure JOIN grant matching the current 5 GHz association. The 8-bit wire
// token can be reused. A delayed grant for a previous, still-unexpired request is indistinguishable,
// so suppress observation for the lifetime of an overlapping reuse.
struct MtkHomeGrantGeometry {
    uint64_t epoch = 0;
    uint8_t token = 0, primary = 0, sco = 0, width = 0, center = 0;

    // Firmware can return the associated 80 MHz block for a primary-only 5 GHz JOIN.
    bool matchesFiveHome(uint64_t generation, uint8_t requestedToken, uint8_t channel,
                         uint8_t operating80Center) const {
        return epoch == generation && token == requestedToken && primary == channel && !sco &&
               ((!width && center == channel) || (width == 1 && operating80Center && center == operating80Center));
    }
};

static inline bool mtkSixRocGeometryMatches(const MtkHomeGrantGeometry &grant, uint8_t primary,
                                           uint8_t linkWidth, uint8_t center) {
    const uint8_t wireWidth = mtkSixRocWidth(linkWidth);
    return primary && wireWidth != 0xff && grant.primary == primary && grant.width == wireWidth &&
           grant.sco == mtkSixRocSco(primary, linkWidth) && grant.center == (linkWidth ? center : primary);
}

struct MtkJoinParkGrant {
    uint64_t tokenDeadline[256] = {};
    uint64_t requestMs = 0, deadline = 0, epoch = 0;
    uint64_t grantObservedAt = 0;
    uint32_t grantDurationMs = 0;
    // Historical evidence and current ownership are independent. A subsequent
    // request without a grant must not relabel the last confirmed geometry.
    MtkHomeGrantGeometry lastConfirmed{}, lastRequest{};
    uint8_t bss = 0, token = 0, channel = 0, rfBand = 2, peer[6] = {};
    bool pending = false, granted = false;

    void clear() { pending = granted = false; }

    // The request timestamp precedes firmware grant creation. For a renewal
    // that must not release a still-live RF3 lease, use the later of the
    // host deadline and the firmware-reported duration measured from receipt
    // of its grant. Receipt is an upper bound on when the firmware started
    // that duration, so this errs on the safe side.
    uint64_t notBeforeExpiry() const {
        if (lastConfirmed.epoch != epoch || !grantObservedAt || !grantDurationMs) return 0;
        const uint64_t observedEnd = grantObservedAt + grantDurationMs;
        return observedEnd > deadline ? observedEnd : deadline;
    }

    void request(uint64_t now, uint8_t bssIdx, uint8_t tok, uint8_t ch, const uint8_t *bssid, uint32_t dwell, uint8_t rf = 2) {
        clear();
        ++epoch;
        const uint64_t oldDeadline = tokenDeadline[tok];
        requestMs = now;
        deadline = now + dwell;
        grantObservedAt = 0;
        grantDurationMs = 0;
        if (deadline > oldDeadline) tokenDeadline[tok] = deadline;
        bss = bssIdx;
        token = tok;
        channel = ch;
        rfBand = rf;
        for (unsigned i = 0; i < sizeof(peer); ++i) peer[i] = bssid[i];
        pending = (rf == 3 || (rf == 2 && ch > 14)) && dwell && now >= oldDeadline;
    }

    void observe(uint64_t now, const uint8_t *tlv, unsigned size) {
        if (!pending && !granted) return;
        if (size < 20 || tlv[0] || tlv[1] || tlv[2] != 20 || tlv[3]) { clear(); return; }
        if (tlv[4] != bss || tlv[5] != token) {
            if (granted) clear();            // A different grant superseded the current radio context.
            return;
        }
        // Single-link JOIN on hardware radio 1. For 6 GHz a narrower grant cannot authorize the requested geometry.
        if (tlv[6] || tlv[7] != channel || tlv[9] != rfBand || tlv[13] != 0 || tlv[14] != 1 ||
            now >= deadline || (rfBand == 3 && (lastRequest.epoch != epoch || tlv[8] != lastRequest.sco ||
            tlv[10] != lastRequest.width || tlv[11] != lastRequest.center || tlv[12]))) { clear(); return; }
        if (!pending) return;                // Duplicate delivery cannot renew the dwell.
        const uint32_t duration = (uint32_t)tlv[16] | (uint32_t)tlv[17] << 8 |
                                  (uint32_t)tlv[18] << 16 | (uint32_t)tlv[19] << 24;
        const uint64_t grantEnd = requestMs + duration;
        if (grantEnd < deadline) deadline = grantEnd;
        pending = false;
        granted = now < deadline;
        if (granted) {
            lastConfirmed = {epoch, token, channel, tlv[8], tlv[10], tlv[11]};
            grantObservedAt = now;
            grantDurationMs = duration;
        }
    }

    bool sameTarget(uint8_t tok, uint8_t ch, const uint8_t *bssid) const {
        if (tok != token || ch != channel) return false;
        for (unsigned i = 0; i < sizeof(peer); ++i) if (peer[i] != bssid[i]) return false;
        return true;
    }

    bool active(uint64_t now, uint8_t tok, uint8_t ch, const uint8_t *bssid) const {
        return granted && now < deadline && sameTarget(tok, ch, bssid);
    }
};
#endif
