// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// MT6639 gen4m 53fa27c5, nicUniCmdFwLogQueryBase / UNI_EVENT_FW_LOG_BUFFER_CTRL.
struct MtkFwLogBase {
    static constexpr uint8_t cid = 0x0b, eid = 0x2b, requestSize = 76;
    static constexpr uint64_t timeoutMs = 250;
    enum State { Unused, Pending, Returned, ZeroAddress, Rejected, Timeout, Reset, SubmitFailed };
    State state = Unused;
    uint8_t seq = 0, ackSeen = 0, lastRing = 0;
    uint32_t epoch = 0, status = 0, address = 0, malformed = 0;
    uint64_t sent = 0;
    uint8_t wire[28] = {};
    unsigned wireSize = 0;

    // The four-bit sequence can wrap many times on a busy link. Use exactly one
    // fresh request per loaded driver and keep its slot out of the shared allocator
    // even after timeout so a delayed RESULT cannot satisfy another WSYS command.
    bool reserved(uint8_t candidate) const {
        return candidate && candidate == __atomic_load_n(&seq, __ATOMIC_RELAXED);
    }
    void arm(uint8_t sequence, uint32_t fw, uint64_t now) {
        __atomic_store_n(&seq, sequence, __ATOMIC_RELAXED);
        epoch = fw;
        sent = now;
        state = Pending;
    }
    static void request(uint8_t (&p)[requestSize], uint8_t sequence) {
        memset(p, 0, sizeof(p));
        p[0] = requestSize; p[3] = 0x41; p[5] = 0x40;
        p[32] = requestSize - 32; p[34] = cid; p[37] = 0xa0; p[39] = sequence;
        p[43] = 7; // ACK | UNI | SET as in the vendor GET_BASE request
        // Four reserved bytes, tag 5 length 24. Every pointer-update field stays zero.
        p[52] = 5; p[54] = 24; p[72] = 1;
    }
    bool expire(uint64_t now, uint32_t fw, bool resetting) {
        if (state != Pending) return false;
        if (resetting || epoch != fw) state = Reset;
        else if (now < sent || now - sent >= timeoutMs) state = Timeout;
        return state != Pending;
    }
    // Called only for event-kind RX slots on the gate. Validate both DMA capacity
    // and the UNI declared length. On 5275 the RX event packet type is 0x3800.
    bool observe(const uint8_t *p, unsigned n, unsigned capacity, uint8_t ring) {
        if (state != Pending || !p || n < 44 || n > capacity ||
            (p[3] >> 3) != 7 || (p[2] & 15) == 1 || p[37] != seq || (p[38] & 6) != 2)
            return false;
        const unsigned length = unsigned(p[32]) | (unsigned(p[33]) << 8);
        if (p[36] == eid) {
            if (n != 60 || length != 28 || p[48] != 1 || p[49] || p[50] != 12 || p[51] || p[52] != 1) {
                ++malformed;
                return false;
            }
            status = p[53];
            if (status) state = Rejected;
            else {
                address = read32(p + 56);
                state = address ? Returned : ZeroAddress;
            }
        } else if (p[36] == 1 && n == 52 && length == 20 &&
                   p[44] == cid && !p[45] && !p[46] && !p[47]) {
            ackSeen = 1;
            status = read32(p + 48);
            if (status) state = Rejected;
        } else return false;
        lastRing = ring;
        wireSize = length;
        memcpy(wire, p + 32, length);
        return state != Pending;
    }
    static uint32_t read32(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    const char *label() const {
        switch (state) {
        case Pending: return "pending";
        case Returned: return "returned";
        case ZeroAddress: return "zero-address";
        case Rejected: return "firmware-rejected";
        case Timeout: return "timeout";
        case Reset: return "firmware-changed";
        case SubmitFailed: return "submission-failed";
        default: return "unused";
        }
    }
};
