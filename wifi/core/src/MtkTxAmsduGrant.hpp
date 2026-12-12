// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// MT6639/5275 reports a per-station TID bitmap in BA_OFFLOAD TX_ADDBA.
// Only the common prefix of the observed 36-byte form has a verified layout.
struct MtkTxAmsduGrant {
    bool armed = false, tid0 = false;
    uint32_t notices = 0;
    uint64_t queued = 0;
    uint64_t lastStatusMs = 0;
    uint32_t statusRequests = 0, statusSkipped = 0;
    bool suppressHwAmsdu = false;
    uint32_t suppressHwAmsduUntilMs = 0;
    uint64_t suppressedHwAmsduFrames = 0;

    void cancelHwAmsduSuppression() {
        suppressHwAmsdu = false;
        suppressHwAmsduUntilMs = 0;
    }
    void clear() { tid0 = false; lastStatusMs = 0; cancelHwAmsduSuppression(); }
    void association(bool enabled) {
        armed = enabled;
        clear();
        statusRequests = statusSkipped = 0;
    }

    // A short, fail-closed A/B window for the grant-specific TXD3.HW_AMSDU request.
    // The control plane validates the exact 6 GHz EHT160 2SS association before arming;
    // the work loop expires it and the TX decision rechecks the negotiated mode.
    static constexpr uint32_t maxSuppressSeconds = 60;
    bool armHwAmsduSuppression(uint32_t nowMs, uint32_t seconds) {
        if (!seconds) { cancelHwAmsduSuppression(); return true; }
        if (seconds > maxSuppressSeconds || !armed || !tid0) {
            cancelHwAmsduSuppression();
            return false;
        }
        suppressHwAmsduUntilMs = nowMs + seconds * 1000u;
        suppressHwAmsdu = true;
        return true;
    }
    bool serviceHwAmsduSuppression(uint32_t nowMs, bool eligible) {
        if (!suppressHwAmsdu) return false;
        if (!eligible || (int32_t)(nowMs - suppressHwAmsduUntilMs) >= 0) {
            cancelHwAmsduSuppression();
            return true;
        }
        return false;
    }
    uint32_t suppressionRemainingMs(uint32_t nowMs) const {
        if (!suppressHwAmsdu || (int32_t)(nowMs - suppressHwAmsduUntilMs) >= 0) return 0;
        return suppressHwAmsduUntilMs - nowMs;
    }
    bool suppressGrantedTxDescriptor(bool eligible, uint32_t nowMs) const {
        return suppressHwAmsdu && tid0 && eligible && suppressionRemainingMs(nowMs) != 0;
    }
    uint32_t grantedTxd3(uint32_t txd3, bool eligible, uint32_t nowMs) const {
        if (suppressGrantedTxDescriptor(eligible, nowMs)) return txd3 & ~(1u << 5);
        return txd3 | (1u << 5);
    }
    void noteSuppressedHwAmsduFrame() {
        if (suppressHwAmsdu) ++suppressedHwAmsduFrames;
    }

    // A tracked status MPDU must leave aggregation. mt7925_tx_prepare_skb()
    // requests periodic status once per quarter second, independent of load.
    bool statusDue(uint64_t nowMs) {
        if (lastStatusMs && nowMs - lastStatusMs < 250) {
            ++statusSkipped;
            return false;
        }
        lastStatusMs = nowMs;
        ++statusRequests;
        return true;
    }
    static uint16_t le(const uint8_t *p) { return uint16_t(p[0] | uint16_t(p[1]) << 8); }

    void observe(const uint8_t *p, uint32_t len, uint32_t cap, uint16_t peer) {
        if (!armed || !p || len < 52 || len > cap || p[36] != 0x2c || (p[38] & 6) != 6) return;
        bool next = tid0;
        unsigned seen = 0;
        for (uint32_t off = 48; off < len;) {
            if (len - off < 4) return;
            const uint8_t *t = p + off;
            const uint16_t size = le(t + 2);
            if (size < 4 || size > len - off) return;
            if (le(t) == 2 && size == 36 && le(t + 4) == peer) {
                ++seen;
                // The bitmap is station-wide. Other TIDs can revoke our bit,
                // but only the TID-0 session itself can first authorize it.
                if (!(t[11] & 1)) next = false;
                else if (t[10] == 0) next = le(t + 6) > 0 && le(t + 6) <= 256 && le(t + 8) < 4096;
            }
            off += size;
        }
        if (!next) clear();
        else tid0 = true;
        notices += seen;
    }

    // Revoke at BA Action ingress, even if the deferred action queue is full.
    void action(const uint8_t *f, uint32_t len, const uint8_t *ap, const uint8_t *sta,
                bool pending, uint8_t dialog) {
        if (!tid0 || !f || len < 28 || f[0] != 0xd0 || f[24] != 3 || memcmp(f + 4, sta, 6) ||
            memcmp(f + 10, ap, 6) || memcmp(f + 16, ap, 6)) return;
        if (f[25] == 2 && len >= 30 && (le(f + 26) & 0xf800) == 0) clear();
        if (f[25] == 1 && len >= 33 && pending && f[26] == dialog) {
            const uint16_t param = le(f + 29);
            if (!(param & 0x3c) && (le(f + 27) || (param & 3) != 3)) clear();
        }
    }

    bool payload(const uint8_t *f, uint32_t len, const uint8_t *ap, const uint8_t *sta) const {
        // Raw three-address protected QoS ToDS, TID 0, Ethernet DA in A3.
        // Only IPv4/IPv6 through the actual SNAP header, excluding group traffic.
        static const uint8_t snap[6] = {0xaa, 0xaa, 3, 0, 0, 0};
        if (!tid0 || len < 34 || f[0] != 0x88 || f[1] != 0x41 || f[24] || f[25] ||
            (f[16] & 1) || memcmp(f + 4, ap, 6) || memcmp(f + 10, sta, 6) || memcmp(f + 26, snap, 6)) return false;
        return (f[32] == 8 && f[33] == 0) || (f[32] == 0x86 && f[33] == 0xdd);
    }
};
