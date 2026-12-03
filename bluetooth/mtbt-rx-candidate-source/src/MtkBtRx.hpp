// Exclusively owned boot-time receive experiment. No over-the-air identity
// or payload is exported; only a match for this dedicated service is counted.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "Mt6639HciOrder.hpp"

namespace MtkBtRx {
constexpr unsigned ObserveMs = 1800, HardwareMs = 2000;
constexpr uint8_t Beacon[16] = {0xa2,0xf7,0x3e,0x4e,0xa1,0xc7,0x98,0x8d,
                                0x59,0x45,0xa9,0x0d,0xaf,0x65,0xb3,0x23};
struct Counts {
    uint32_t events = 0, reports = 0, matched = 0, other = 0, incomplete = 0,
             truncated = 0, reserved = 0, badAD = 0, badEvent = 0, rssiN = 0;
    int rssiMin = 127, rssiMax = -128;
};

enum class AD { Match, Other, Bad };
inline AD advertisement(const uint8_t* p, unsigned n) {
    bool matched = false;
    while (n) {
        const unsigned len = *p++;
        --n;
        if (!len) {
            while (n--) if (*p++) return AD::Bad;
            break;
        }
        if (len > n) return AD::Bad;
        if (p[0] == 0x07) {
            if (len == 1 || (len - 1) % 16) return AD::Bad;
            for (unsigned i = 1; i < len; i += 16)
                if (!memcmp(p + i, Beacon, sizeof(Beacon))) matched = true;
        }
        p += len;
        n -= len;
    }
    return matched ? AD::Match : AD::Other;
}

inline void observeReport(Counts& c, const uint8_t* b, size_t size) {
    ++c.events;
    if (size < 4 || b[0] != 0x3e || b[2] != 0x0d || b[1] + 2u != size || !b[3]) {
        ++c.badEvent;
        return;
    }
    size_t at = 4;
    for (unsigned i = 0; i < b[3]; ++i) {
        if (size - at < 24 || b[at + 23] > size - at - 24) {
            ++c.badEvent;
            return;
        }
        at += 24 + b[at + 23];
    }
    if (at != size) {
        ++c.badEvent;
        return;
    }
    at = 4;
    for (unsigned i = 0; i < b[3]; ++i) {
        const uint8_t* p = b + at;
        const unsigned len = p[23];
        at += 24 + len;
        ++c.reports;
        switch ((p[0] >> 5) & 3) {
        case 1: ++c.incomplete; continue;
        case 2: ++c.truncated; continue;
        case 3: ++c.reserved; continue;
        }
        const AD ad = advertisement(p + 24, len);
        if (ad == AD::Bad) { ++c.badAD; continue; }
        if (ad == AD::Other) { ++c.other; continue; }
        ++c.matched;
        const int rssi = p[13] < 128 ? p[13] : int(p[13]) - 256;
        if (rssi >= -127 && rssi <= 20) {
            ++c.rssiN;
            if (rssi < c.rssiMin) c.rssiMin = rssi;
            if (rssi > c.rssiMax) c.rssiMax = rssi;
        }
    }
}

// Packet boundaries can cross USB completions. Obtain the window for each
// new event (including two events in the same transfer); never relabel a
// partially captured report if an enable/stop occurred while receiving it.
struct Framer {
    uint8_t bytes[257] = {};
    unsigned used = 0;
    uint8_t window = 0;
    template <typename Window, typename Deliver>
    void feed(const uint8_t* p, unsigned n, Window current, Deliver deliver) {
        while (n) {
            if (!used) window = current();
            const unsigned need = used < 2 ? 2u : 2u + bytes[1];
            const unsigned count = n < need - used ? n : need - used;
            memcpy(bytes + used, p, count);
            used += count;
            p += count;
            n -= count;
            if (used >= 2 && used == 2u + bytes[1]) {
                deliver(bytes, used, window);
                used = 0;
            }
        }
    }
};

struct Outcome {
    const char* result = "initial reset failed";
    bool windowA = false, windowB = false, restored = false;
};

// This path owns both the host and transport endpoints, so it can authorize
// the auxiliary HCI command. Only the actual controller event from io.cc is
// passed to HciOrder. The A window intentionally exercises the raw baseline.
template <typename IO>
bool ordered(IO& io, mt6639::HciOrder& order, const mt6639::Command& host,
             const char* tag, bool expectExtra, uint8_t window = 0) {
    mt6639::Command wire{};
    auto plan = order.begin(host, true, wire);
    if (expectExtra) {
        if (plan != mt6639::Plan::SendExtraThenReplan || wire.opcode != 0x2001) return false;
        int rc = io.command("maskB", wire, 0);
        if (rc < 0 || order.observe(io.cc, io.ccLength) != mt6639::Reply::Extra || rc != 0) return false;
        plan = order.begin(host, true, wire);
    }
    if (plan != mt6639::Plan::SendHost) return false;
    const int rc = io.command(tag, wire, window);
    return rc >= 0 && order.observe(io.cc, io.ccLength) == mt6639::Reply::Host && rc == 0;
}

template <typename IO>
void run(IO& io, mt6639::HciOrder& order, Outcome& state) {
    const mt6639::Command reset = {0x0c03, 0, {}};
    // Primary mask: Command Complete, Command Status and LE Meta.
    const mt6639::Command classicMask = {0x0c01, 8, {0,0x60,0,0,0,0,0,0x20}};
    // Keep LE Scan Timeout (subevent 0x11, bit16) in both experiments.
    const mt6639::Command baseline = {0x2001, 8, {0,0,1,0,0,0,0,0}};
    const mt6639::Command parameters = {0x2041, 8, {0,0,1,0,0x30,0,0x30,0}};
    const mt6639::Command on = {0x2042, 6, {1,0,HardwareMs / 10,0,0,0}};
    const mt6639::Command off = {0x2042, 6, {0,0,0,0,0,0}};
    if (!ordered(io, order, reset, "resetA", false)) return;
    state.result = "setup failed";
    if (io.command("classicMask", classicMask, 0) == 0 &&
        ordered(io, order, baseline, "maskA", false) &&
        ordered(io, order, parameters, "params", false)) {
        state.result = "window A incomplete";
        if (io.command("onA", on, 1) == 0) {
            const bool full = io.waitWindow(1);
            const bool stopped = io.command("offA", off, 0) == 0;
            state.windowA = full && stopped;
        }
        if (state.windowA && io.drainGap()) {
            state.result = "window B incomplete";
            if (ordered(io, order, on, "onB", true, 2)) {
                const bool full = io.waitWindow(2);
                const bool stopped = ordered(io, order, off, "offB", false);
                state.windowB = full && stopped;
            }
        }
    }
    // An ambiguous earlier transfer poisons io; no new USB command can be
    // sent. The scan's finite duration still applies independently of this code.
    state.restored = io.command("resetEnd", reset, 0) == 0;
    if (state.windowA && state.windowB)
        state.result = state.restored ? "both windows complete and reset" : "both windows complete; final reset uncertain";
}
}
