// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// Each TX_FREE status header describes a transmission. Its token list may
// contain several Ethernet frames aggregated into the same MPDU.
struct MtkLinkTxGroup {
    bool peer = false;
    bool pending = false;
    bool failed = false;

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

    void authorize() {
        for (bool &slot : eligible) slot = false;
        frames = failures = 0;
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
