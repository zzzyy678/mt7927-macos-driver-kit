#pragma once
#include <stdint.h>

enum class MtkHeWindow { Collect, Hold, Lower, Raise };

// ACKs are sampled, not reported per MSDU. Never discard a small, healthy
// batch merely because the tick ran before enough evidence for a raise.
static inline MtkHeWindow mtkHeWindow(uint32_t ack, uint32_t fail, uint32_t tries) {
    uint64_t total = (uint64_t)ack + fail;
    if (total < 8) return MtkHeWindow::Collect;
    if (fail && (uint64_t)tries * 2 > total * 3) return MtkHeWindow::Lower;
    if (total < 60) return MtkHeWindow::Collect;
    return !fail && tries <= total + total / 16 ? MtkHeWindow::Raise : MtkHeWindow::Hold;
}

static inline uint16_t mtkHeSpeWord(uint8_t mcs, bool twoStreams) {
    return (uint16_t)(0x200u | (twoStreams ? 1u << 10 : 0u) | mcs);
}

// A token may be reused after a host timeout. TX_FREE identifies only the token,
// so every outstanding generation must be returned before its table slot is safe
// to rewrite. Software retirement does not touch this ledger.
template<unsigned Slots> struct MtkHeTxRefs {
    struct Token {
        uint16_t pending = 0;
        bool uses26 = false, usesRf3Ptk = false;
    };
    Token tokens[Slots]{};
    unsigned referencing = 0, rf3PtkSlots = 0;

    void queued(unsigned slot, bool uses26, bool usesRf3Ptk = false) {
        Token &t = tokens[slot];
        if (t.pending != UINT16_MAX) ++t.pending;
        if (usesRf3Ptk && !t.usesRf3Ptk) {
            t.usesRf3Ptk = true;
            ++rf3PtkSlots;
        }
        if (uses26 && !t.uses26) {
            t.uses26 = true;
            ++referencing;
        }
    }

    void released(unsigned slot) {
        Token &t = tokens[slot];
        // Saturation leaves the token ambiguous until the hardware ring is reset.
        if (!t.pending || t.pending == UINT16_MAX) return;
        if (--t.pending) return;
        if (t.usesRf3Ptk) {
            t.usesRf3Ptk = false;
            --rf3PtkSlots;
        }
        if (t.uses26) {
            t.uses26 = false;
            --referencing;
        }
    }
};

struct MtkHeRateControl {
    static constexpr uint8_t probeLimit = 4;
    static constexpr uint64_t probeMs = 180, drainMs = 25, cooldownMs = 10000;
    uint8_t mcs = 4, proven = 4, sent = 0, nss = 0, maxMcs = 0;
    uint16_t word = 0;
    uint32_t ack = 0, fail = 0, tries = 0, probes = 0, fallbacks = 0;
    uint32_t unanswered = 0;
    uint64_t firstSampleMs = 0, retryAfterMs = 0, drainUntilMs = 0;
    uint32_t drainTimeouts = 0;

    bool probing() const { return mcs != proven; }
    bool draining() const { return drainUntilMs != 0; }
    bool blocked() const { return draining() || (probing() && sent >= probeLimit); }

    bool suspend() {
        bool restore = probing();
        mcs = proven;
        drainUntilMs = 0;
        ack = fail = tries = unanswered = sent = 0;
        return restore;
    }

    void submitted(uint64_t now) {
        if (!unanswered) firstSampleMs = now;
        if (unanswered < 255) ++unanswered;
        if (probing() && sent < probeLimit) ++sent;
    }

    void feedback(uint16_t rate, bool good, unsigned count) {
        if (!word || rate != word || (probing() && !sent)) return;
        if (good) {
            ++ack;
            if (!probing()) unanswered = 0;
        } else {
            ++fail;
        }
        tries += count ? count : 1;
    }

    // Return true when slot 26 needs reprogramming. Timeout starts with an
    // actual sampled payload submission, including the first frame after idle.
    bool service(uint64_t now, unsigned slot26Tokens) {
        if (probing()) {
            if (!sent) return false;
            const bool expired = now - firstSampleMs >= probeMs;
            const bool restore = fail || (expired && !ack);
            if (restore) {
                mcs = proven;
                ++fallbacks;
                retryAfterMs = now + cooldownMs;
            } else if (ack >= 2 || (expired && ack)) {
                proven = mcs;
            } else {
                return false;
            }
            ack = fail = tries = unanswered = sent = 0;
            return restore;
        }
        const bool silent = unanswered >= 2 && now - firstSampleMs >= 2 * probeMs;
        const auto action = mtkHeWindow(ack, fail, tries);
        if (mcs > 4 && (silent || action == MtkHeWindow::Lower)) {
            drainUntilMs = 0;
            --mcs;
            proven = mcs;
            ++fallbacks;
            retryAfterMs = now + cooldownMs;
        } else if (draining() && (now >= drainUntilMs || action != MtkHeWindow::Raise || silent)) {
            // A delayed timer or failed old-rate sample invalidates this trial.
            if (now >= drainUntilMs) ++drainTimeouts;
            drainUntilMs = 0;
            retryAfterMs = now + cooldownMs;
            ack = fail = tries = 0;
            return false;
        } else if (action == MtkHeWindow::Raise && mcs < maxMcs && now >= retryAfterMs) {
            if (slot26Tokens) {
                if (!draining()) drainUntilMs = now + drainMs;
                return false;
            }
            drainUntilMs = 0;
            ++mcs;
            ++probes;
        } else {
            if (action != MtkHeWindow::Collect) ack = fail = tries = 0;
            return false;
        }
        ack = fail = tries = unanswered = sent = 0;
        return true;
    }
};
