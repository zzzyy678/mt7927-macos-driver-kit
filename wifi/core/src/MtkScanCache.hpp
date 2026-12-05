// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include "MtkPartialScan.h"
#include "MtkLegacyScanPlan.hpp"

struct MtkScanScope {
    uint64_t link;
    uint32_t domain;
    uint8_t channel, band;
    bool dbdc;

    bool operator==(const MtkScanScope &other) const {
        return link == other.link && domain == other.domain && channel == other.channel &&
               band == other.band && dbdc == other.dbdc;
    }
};

struct MtkScanCache {
    static constexpr uint64_t freshMs = 30000, sixPowerFreshMs = 120000, busyMs = 2500;
    static constexpr uint8_t scanDoneState = 7;
    uint32_t domain = 0, previousPackets = 0;
    uint64_t sampledAt = 0, busyAt = 0, completeAt = 0;
    MtkScanScope running{}, complete{};
    mtk_scan_channel_set submitted{};
    uint8_t seq = 0, channels = 0, visited = 0;
    uint8_t lastChannels = 0, lastVisited = 0, lastState = 0xff;
    bool looking = false, verified = false, lastVerified = false, sawBasic = false;
    unsigned waiting = 0, attached = 0, cached = 0;
    uint64_t cacheDue = 0;
    uint32_t reused = 0, joined = 0, forced = 0, native = 0, completions = 0;

    // Sample a directly addressed, protected peer IP frame on the 2.4 GHz home
    // channel at most once per traffic sampling interval, after a complete sweep.
    bool sampleTwoHome = true, homeReceiptOpen = false;
    uint64_t twoHomeAt = 0;

    struct Partial {
        mtk_scan_channel_set set{};
        MtkScanScope scope{};
        uint64_t ticket = 0;
        uint32_t generation = 0;
        bool queued = false, active = false;
        MtkLegacyScanMode mode = MtkLegacyScanMode::Active;
        bool passive() const { return mode != MtkLegacyScanMode::Active; }
        int result = -1;
    } partial;
    uint32_t forceAssigned = 0, activeForce = 0;
    uint64_t physicalDoneMs = 0;
    // A forced full sweep may receive home data while the firmware results settle.
    // Keep the first qualified RX private until finish() validates the sweep.
    struct {
        uint8_t peer[6]{};
        uint64_t rx = 0;
        uint16_t protocol = 0;
        uint8_t channel = 0;
    } earlyHome;

    bool awaitingEarlyHome() const {
        return activeForce && !partial.active && looking && sawBasic && verified && physicalDoneMs && !earlyHome.rx;
    }

    void sample(uint64_t now, uint32_t packets) {
        if (sampledAt && now - sampledAt < 1000) return;
        if (sampledAt && now - sampledAt <= busyMs && packets - previousPackets >= 64)
            busyAt = now;
        sampleTwoHome = true;
        previousPackets = packets;
        sampledAt = now;
    }
    bool hot(uint64_t now) const { return busyAt && now - busyAt < busyMs; }
    bool fresh(uint64_t now, const MtkScanScope &scope) const {
        return completeAt && now - completeAt < freshMs && complete == scope;
    }
    bool sixHomeInterval(uint64_t now, const MtkScanScope &scope) const {
        return waiting && forced == forceAssigned && !partial.queued && !partial.active &&
               !looking && sawBasic && physicalDoneMs && complete == scope &&
               now >= physicalDoneMs && now - physicalDoneMs < 4000;
    }
    void start(const MtkScanScope &scope, uint8_t scanSeq, uint8_t count) {
        earlyHome = {};
        homeReceiptOpen = false;
        submitted = {};
        running = scope;
        seq = scanSeq;
        channels = count;
        visited = 0;
        verified = sawBasic = false;
        looking = true;
        completeAt = twoHomeAt = 0;
        sampleTwoHome = true;
        attached = waiting;
        waiting = 0;
    }
    void failedStart() {
        looking = false;
        waiting += attached;
        attached = 0;
    }
    // Unified scan-done header and BASIC TLV from MT6639 nic_uni_cmd_event.h.
    // ucCompleteChanCount is a firmware diagnostic, not a proof that the
    // requested channel list was only partially serviced. Vendor and Linux
    // stacks complete the scan from a sequence-matched BASIC event whose
    // ucCurrentState is FW_SCAN_STATE_SCAN_DONE.
    void observe(const uint8_t *p, uint32_t len, uint32_t cap) {
        if (!looking || !p || len < 60 || len > cap || p[36] != 0x0e ||
            !(p[38] & 4) || (p[44] & 0x7f) != seq) return;
        const uint32_t end = 32u + uint32_t(p[32]) + (uint32_t(p[33]) << 8);
        if (end > len || end < 60) return;
        bool basic = false;
        uint8_t count = 0, state = 0xff;
        for (uint32_t off = 48; off < end;) {
            if (end - off < 4) return;
            const unsigned tag = unsigned(p[off]) + (unsigned(p[off + 1]) << 8);
            const unsigned size = unsigned(p[off + 2]) + (unsigned(p[off + 3]) << 8);
            if (size < 4 || (size & 3) || size > end - off) return;
            if (!tag) {
                if (size != 12 || basic) return;
                basic = true;
                count = p[off + 4];
                state = p[off + 5];
            }
            off += size;
        }
        if (basic && state == scanDoneState) {
            sawBasic = true;
            visited = count;
            verified = true;
        }
    }
    void finish(uint64_t now, const MtkScanScope &scope, bool success) {
        lastVisited = visited;
        lastChannels = channels;
        lastState = sawBasic ? scanDoneState : 0xff;
        lastVerified = success && looking && verified && running == scope;
        completeAt = lastVerified ? now : 0;
        complete = running;
        looking = false;
    }
};
