// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// Accessed only on the core work loop. An unsuccessful local TX submission does
// not consume the one-shot. Retries in an already selected join keep its limit.
struct MtkNextAssocPhy {
    enum : uint8_t { Auto = 0, Ax = 1, Ac = 2 };
    uint64_t peer = 0;
    uint8_t pending = Auto, selected = Auto;

    void arm(uint64_t associatedPeer, uint8_t ceiling) {
        peer = ceiling ? associatedPeer : 0;
        pending = ceiling;
    }
    void begin(uint64_t target) {
        selected = target && peer == target ? pending : static_cast<uint8_t>(Auto);
    }
    void submitted() {
        arm(0, Auto);
    }
};
