// SPDX-License-Identifier: ISC
#pragma once
#include "MtkRxWatch.h"
#include "MtkRoc.hpp"

// One attempt per expired, proven infrastructure lease. Keep the traffic evidence
// separate from the firmware-reload budget and from the unheld-park RX-only policy.
struct MtkHomeRenew {
    enum Phase : uint8_t { Idle, WaitGrant, WaitData, Failed, Restored };
    Phase phase = Idle;
    uint64_t epoch = 0, sampleAt = 0, waitUntil = 0, mainAtGrant = 0;
    uint32_t packetsAtGrant = 0, attempts = 0, grants = 0, restores = 0, failures = 0;
    mtk_rxwatch demand{};
    MtkHomeGrantGeometry previous{}, requested{}, received{};

    bool waiting() const { return phase == WaitGrant || phase == WaitData; }
    void fail(uint64_t main = 0, uint32_t packets = 0) {
        if (waiting()) {
            ++failures;
            phase = Failed;
            mainAtGrant = main;
            packetsAtGrant = packets;
        }
        demand.have_sample = false;
    }
    void select(uint64_t nextEpoch) {
        if (epoch == nextEpoch) return;
        fail();
        epoch = nextEpoch;
        phase = Idle;
        mtk_rxwatch_init(&demand, 2500, 1, 0, false);
        demand.max_gap_ms = 5000;
    }

    bool stalled(uint64_t now, uint64_t released, uint64_t mcu, uint32_t tx) {
        // Sample sparse application traffic over 2.5 s. More than 5 s between
        // samples, MCU inactivity, TX inactivity, or MAIN progress breaks continuity.
        if (demand.have_sample) {
            const uint64_t elapsed = now - sampleAt;
            if (elapsed < 2500) return false;
            if (elapsed > 5000 || mcu <= demand.last_mcu || tx == demand.last_tx)
                demand.have_sample = false;
        }
        sampleAt = now;
        return mtk_rxwatch_step(&demand, now, released, mcu, tx, true) == MTK_RXW_WOULD;
    }
};
