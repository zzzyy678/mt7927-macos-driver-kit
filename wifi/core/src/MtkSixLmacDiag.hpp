// SPDX-License-Identifier: ISC
#pragma once
#include "MtkLmacMib.hpp"

// 6 GHz-only diagnostic client for the existing asynchronous, read-only LMAC MIB query.
// Private MtkLmacMib instance: no FIFO/recovery/noise/path code ever reads it.
// Budget, minimum interval and unresolved-sequence quarantine survive session changes.
struct MtkSixLmacDiag {
    static constexpr uint32_t txWindowMs = 100, txThreshold = 500;
    static constexpr uint64_t periodMs = 250, tailMs = 2000;
    static constexpr uint32_t maxRequests = 160;

    MtkLmacMib mib;                    // private 8-counter request/reply state
    uint64_t nextMs = 0, untilMs = 0, txAtMs = 0;
    uint32_t txPktsAt = 0, sent = 0, armTxPkts = 0, highDelta = 0;
    uint64_t highMs = 0;
    uint16_t unresolvedMask = 0;       // in-flight/aborted sequences: never reused this start
    uint32_t attEpoch = 0, attempt = 0;
    uint8_t band = 0, ch = 0, bssid[6]{};
    bool keyValid = false, stopped = false, visible = false, txStarted = false;

    bool reserved(uint8_t seq) const { return seq && seq < 16 && (__atomic_load_n(&unresolvedMask, __ATOMIC_RELAXED) & (uint16_t(1u) << seq)); }
    void resolveSeq() { if (mib.seq) __atomic_fetch_and(&unresolvedMask, uint16_t(~(uint16_t(1u) << mib.seq)), __ATOMIC_RELAXED); }

    // Change of association/attempt/channel/peer: keep sent/stopped/nextMs/unresolved.
    // Any in-flight/error/undecidable reply at switch time bans further sends for good;
    // a completed valid SAMPLE is resolved and may be discarded cleanly.
    void resetSession(uint64_t now, uint32_t txPackets, uint32_t e, uint32_t a,
                      uint8_t rf, uint8_t c, const uint8_t *b) {
        (void)now;
        if (mib.state != MtkLmacMib::IDLE && mib.state != MtkLmacMib::SAMPLE) stopped = true;
        mib = MtkLmacMib{};
        untilMs = 0; txStarted = false; txAtMs = 0; txPktsAt = txPackets;
        armTxPkts = 0; highDelta = 0; highMs = 0;
        attEpoch = e; attempt = a; band = rf; ch = c; memcpy(bssid, b, 6);
        keyValid = true; visible = false;
    }
    bool keyMatches(uint32_t e, uint32_t a, uint8_t rf, uint8_t c, const uint8_t *b) const {
        return keyValid && attEpoch == e && attempt == a && band == rf && ch == c && !memcmp(bssid, b, 6);
    }
    // Cheap 100 ms TX detector; the rate threshold scales with the actual elapsed dt.
    bool detectHigh(uint64_t now, uint32_t txPackets, uint32_t &delta) {
        if (!txStarted || now - txAtMs >= txWindowMs) {
            const uint64_t dt = txStarted ? now - txAtMs : 0;
            delta = txStarted ? txPackets - txPktsAt : 0;
            txStarted = true; txAtMs = now; txPktsAt = txPackets;
            return dt >= txWindowMs && dt <= 200 && uint64_t(delta) * 100 >= uint64_t(txThreshold) * dt;
        }
        return false;
    }
    void commitHigh(uint64_t now, uint32_t delta) {
        untilMs = now + tailMs; highDelta = delta; highMs = now;
    }
    bool tailActive(uint64_t now) const { return untilMs && now < untilMs; }
    bool timedOut(uint64_t now) const {
        return mib.state == MtkLmacMib::WAIT && now >= mib.sent && now - mib.sent >= MtkLmacMib::timeoutMs;
    }
    bool canRequest(uint64_t now) const {
        return !stopped && sent < maxRequests && mib.state == MtkLmacMib::IDLE && now >= nextMs && tailActive(now);
    }
    void arm(uint64_t now, uint8_t seq, uint64_t grant, uint32_t e, uint32_t a,
             uint8_t tok, uint8_t c, const uint8_t *b, uint32_t txPackets, uint8_t *out) {
        mib.arm(now, seq, grant, e, a, tok, c, b, out);
        if (seq) __atomic_fetch_or(&unresolvedMask, uint16_t(1u << seq), __ATOMIC_RELAXED);
        armTxPkts = txPackets; nextMs = now + periodMs; ++sent;
    }
    // Error/abnormal stop: permanent for this start; preserve nextMs/sent/quarantine.
    void stop() {
        stopped = true; untilMs = 0;
        if (mib.state == MtkLmacMib::WAIT) mib.state = MtkLmacMib::STALE;
    }
    // Clean owner loss (no in-flight) clears the tail only. In-flight loss quarantines and stops.
    void ownerLost() {
        if (mib.state == MtkLmacMib::WAIT) { stopped = true; mib.state = MtkLmacMib::STALE; }
        untilMs = 0;
    }
};
