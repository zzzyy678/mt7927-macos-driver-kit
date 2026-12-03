// SPDX-License-Identifier: ISC
// d77: passive, payload-free IO diagnostics. All times are monotonic milliseconds supplied by the caller,
// NOT timer callback counts. These helpers neither clear a guard nor request recovery.
// The core's existing work-loop serialization contract still applies: these counters are not locks and
// cannot make concurrent callers safe. Off-gate observations are counted, not repaired here.
#ifndef MTK_IO_DIAG_HPP
#define MTK_IO_DIAG_HPP
#include <stdint.h>

struct MtkDispatchTrace {
    enum : uint8_t { UNKNOWN = 0, DATA = 1, MCU = 2, DATA1 = 3 };
    static bool isData(uint8_t source) { return source == DATA || source == DATA1; }
    enum : uint8_t { IDLE = 0, ENTER = 1, RATE = 2, MGMT = 3, FRAME = 4, PARSE = 5,
                    TXS = 6, TXFREE = 7, EVENT = 8 };
    struct Context { uint64_t sinceMs; uint8_t source, kind, stage; uint16_t frameWire = 0; } current = {};
    uint32_t depth = 0, maxDepth = 0;
    uint64_t entered = 0, exited = 0, offGate = 0, unbalanced = 0, peakMs = 0;
    Context enter(uint64_t now, uint8_t source, uint8_t kind, bool inGate) {
        const Context parent = current;
        ++entered;
        if (!inGate) ++offGate;
        ++depth;
        if (depth > maxDepth) maxDepth = depth;
        current = {now, source, kind, ENTER};
        return parent;
    }
    uint64_t heldMs(uint64_t now) const {
        return depth && now >= current.sinceMs ? now - current.sinceMs : 0;
    }
    void leave(uint64_t now, const Context &parent) {
        if (!depth) { ++unbalanced; return; }
        const uint64_t elapsed = heldMs(now);
        if (elapsed > peakMs) peakMs = elapsed;
        --depth;
        ++exited;
        current = parent;                    // stack nesting restores its parent, never resets a live guard
    }
};

struct MtkCmdTrace {
    enum { HISTORY = 8 };
    struct Failure {
        uint64_t atMs, elapsedMs;
        int32_t rc;
        uint32_t dispatchDepth;
        uint16_t tag;                        // only ROC/SCAN first TLV; 0xffff means not interpreted
        uint8_t cid, soft, source, kind, stage, inGate;
    } failures[HISTORY] = {};
    uint64_t calls = 0, matched = 0, txFailed = 0, softTimeout = 0, hardTimeout = 0;
    uint64_t dispatchRejected = 0, deadRejected = 0, badSize = 0, other = 0;
    uint64_t rocFailed = 0, scanFailed = 0, failureCount = 0, offGate = 0;
    uint32_t active = 0, maxActive = 0;
    void begin(bool inGate) {
        ++calls;
        if (!inGate) ++offGate;
        if (++active > maxActive) maxActive = active;
    }
    int finish(uint64_t now, uint64_t started, uint8_t cid, uint16_t tag, bool soft, int rc,
               const MtkDispatchTrace &dispatch, bool inGate) {
        if (active) --active;
        if (rc == 0) { ++matched; return rc; } // accepted reply: RESULT or compatible payload; see uniReplyTrace
        switch (rc) {
        case -10: ++badSize; break;
        case -11: ++txFailed; break;
        case -12: if (soft) ++softTimeout; else ++hardTimeout; break;
        case -13: ++dispatchRejected; break;
        case -14: ++deadRejected; break;
        default: ++other; break;
        }
        if (cid == 0x27) ++rocFailed;
        if (cid == 0x16) ++scanFailed;
        Failure &f = failures[failureCount++ % HISTORY];
        f = {now, now >= started ? now - started : 0, rc, dispatch.depth, tag, cid, (uint8_t)soft,
             dispatch.current.source, dispatch.current.kind, dispatch.current.stage, (uint8_t)inGate};
        return rc;
    }
};
#endif
