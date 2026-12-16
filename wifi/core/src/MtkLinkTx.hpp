// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// The global last RX vector can be a different BSS or predate this
// association. Never let it widen a 2.4 GHz link above its HT operation.
static inline uint8_t mtkTwoObservedWidth(bool ht, uint8_t channel, uint8_t observed) {
    return ht && channel<=1 && observed<=channel ? observed : (ht && channel<=1 ? channel : 0);
}

// Each TX_FREE status header describes a transmission. Its token list may
// contain several Ethernet frames aggregated into the same MPDU.
struct MtkLinkTxGroup {
    bool peer = false;
    bool pending = false;
    bool failed = false;
    uint8_t rawStatus = 0, tries = 0;
    void observe(uint32_t info) {
        rawStatus = uint8_t((info >> 28) & 3);
        tries = uint8_t((info >> 24) & 15);
    }

    void pair(bool isPeer) {
        peer = isPeer;
        pending = false;
    }

    void header(bool error) {
        pending = peer;
        failed = error;
    }
};

template<unsigned Slots>
struct MtkLinkTx {
    bool eligible[Slots]{};
    uint32_t frames = 0;
    uint32_t failures = 0;
    // TX_FREE describes one status group, not every constituent MSDU.
    // These are raw firmware fields; not an ACK counter or an on-air trace.
    uint32_t statuses[4]{}, failedCount[16]{}, sentTries = 0;
    // BA_OFFLOAD may own TID 0 even while the host is still waiting
    // for ADDBA. Use the normal sampled MPDU path only after repeated
    // failures in that case. Never change the agreement or the rate.
    uint32_t isolated = 0, isolatedOffload = 0, isolatedFailures = 0;
    bool isolatedStatus(uint32_t now, uint32_t last, uint32_t inFlight,
                        uint8_t ba, bool offloaded) const {
        const unsigned threshold = offloaded ? 2u : 1u;
        return ba == 1 && !inFlight && last && uint32_t(now-last) >= 150 &&
               uint32_t(now-last) < 0x80000000u && isolatedFailures >= threshold;
    }
    void observeTwo(unsigned slot, const MtkLinkTxGroup &group) {
        if (slot>=Slots || !eligible[slot] || !group.pending || !group.peer) return;
        ++statuses[group.rawStatus & 3];
        sentTries += group.tries;
        if (group.failed) ++failedCount[group.tries & 15];
        if (group.failed && group.rawStatus == 1 && group.tries == 15) ++isolatedFailures;
    }

    // Same peer and grouping as released(). Keep the first failing status
    // until reauthorization. No packet content and no IORegistry work on RX.
    struct SixFailure {
        uint32_t ms = 0, groupsBefore = 0, failedBefore = 0, grant = 0;
        uint8_t status = 0, tries = 0, flags = 0;
    } sixFirst;
    void observeSix(unsigned slot, const MtkLinkTxGroup &g, uint32_t ms,
                    uint32_t grant, uint8_t flags) {
        if (slot >= Slots || !eligible[slot] || !g.peer || !g.pending || !g.failed) return;
        if (!sixFirst.status)
            sixFirst = {ms, frames, failures, grant, g.rawStatus, g.tries, flags};
        ++statuses[g.rawStatus & 3];
        ++failedCount[g.tries & 15];
        sentTries += g.tries;
    }
    void authorize() {
        sixFirst = {};
        for (bool &slot : eligible) slot = false;
        isolated = isolatedOffload = isolatedFailures = 0;
        frames = failures = sentTries = 0;
        for (auto &x: statuses) x=0;
        for (auto &x: failedCount) x=0;
    }

    void released(unsigned slot, MtkLinkTxGroup &group) {
        if (eligible[slot] && group.pending) {
            ++frames;
            if (group.failed) ++failures;
            group.pending = false;
        }
        eligible[slot] = false;
    }
};
