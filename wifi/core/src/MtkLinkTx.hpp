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
    // Use the existing per-frame status path for isolated 2.4 GHz
    // unicast while a BA request has no agreement. Keep rate adaptation
    // and the normal retry limit. Count requests, never inferred ACKs.
    uint32_t isolated = 0;
    bool isolatedStatus(uint32_t now, uint32_t last, uint32_t inFlight,
                        uint8_t ba, bool offloaded) const {
        return ba == 1 && !offloaded && !inFlight && last && uint32_t(now-last) >= 150 &&
               uint32_t(now-last) < 0x80000000u && failures && failedCount[15] && statuses[1];
    }
    void observeTwo(unsigned slot, const MtkLinkTxGroup &group) {
        if (slot>=Slots || !eligible[slot] || !group.pending || !group.peer) return;
        ++statuses[group.rawStatus & 3];
        sentTries += group.tries;
        if (group.failed) ++failedCount[group.tries & 15];
    }

    void authorize() {
        for (bool &slot : eligible) slot = false;
        isolated = 0;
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
