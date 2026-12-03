// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// 5275 uses these three customer keys; gen4m CMD_FORMAT_V1 defines the GET.
// Only a single supplied key paired with an explicit ASCII boolean is evidence.
struct MtkFwLogConfig {
    static constexpr unsigned count = 3, tagSize = 280, requestSize = 48 + 4 + tagSize;
    static constexpr uint64_t replyMs = 250, batchMs = 1500;
    enum State { Queued, Pending, Verified, Unverified, Rejected, TimedOut, Changed, Busy, SendFailed };
    struct Row {
        State state = Queued;
        uint8_t seq = 0, value = 0, ring = 0, raw[64] = {};
        unsigned elements = 0, items = 0, bytes = 0, rawSize = 0, malformed = 0;
        bool sawBody = false, ack = false;
        uint32_t status = 0;
        uint64_t sent = 0;
    } rows[count];
    unsigned current = 0;
    uint16_t slots = 0;
    uint32_t epoch = 0, attempt = 0;
    uint8_t peer[6] = {};
    uint64_t started = 0;
    bool used = false;

    static const char *key(unsigned i) {
        switch (i) {
        case 0: return "FwLogSramDropFront";
        case 1: return "FwLogSramSemaEn";
        case 2: return "FwLogSramEvtBlock";
        default: return nullptr;
        }
    }
    static const char *label(State s) {
        switch (s) {
        case Queued: return "queued";
        case Pending: return "pending";
        case Verified: return "verified";
        case Unverified: return "unverified";
        case Rejected: return "firmware-rejected";
        case TimedOut: return "timeout";
        case Changed: return "association-or-firmware-changed";
        case Busy: return "queue-busy";
        default: return "submission-failed";
        }
    }
    bool reserved(uint8_t seq) const {
        return seq > 0 && seq < 16 && (__atomic_load_n(&slots, __ATOMIC_RELAXED) & (1u << seq));
    }
    void arm(uint8_t seq, uint64_t now) {
        Row &r = rows[current];
        r.seq = seq;
        r.sent = now;
        r.state = Pending;
        // No reuse for different keys or ordinary commands, including after a late generic RESULT.
        __atomic_fetch_or(&slots, uint16_t(1u << seq), __ATOMIC_RELAXED);
    }
    static void request(uint8_t (&p)[requestSize], unsigned i, uint8_t seq) {
        memset(p, 0, sizeof(p));
        p[0] = requestSize & 255; p[1] = requestSize >> 8; p[3] = 0x41; p[5] = 0x40;
        p[32] = (requestSize - 32) & 255; p[33] = (requestSize - 32) >> 8;
        p[34] = 0x0e; p[37] = 0xa0; p[39] = seq; p[43] = 2; // UNI query, ACK and SET clear
        p[52] = 1; p[54] = tagSize & 255; p[55] = tagSize >> 8;
        p[56] = 68; p[58] = 1;
        const char *name = key(i);
        const unsigned size = unsigned(strlen(name));
        p[61] = static_cast<uint8_t>(size); // item type, value length, and entire value buffer stay zero
        memcpy(p + 64, name, size);
    }
    static unsigned le16(const uint8_t *p) { return unsigned(p[0]) | unsigned(p[1]) << 8; }
    static bool zeros(const uint8_t *p, unsigned n) {
        for (unsigned i = 0; i < n; ++i) if (p[i]) return false;
        return true;
    }
    static bool space(uint8_t b) { return b == ' ' || b == '\t' || b == '\r' || b == '\n'; }
    static bool boolean(uint8_t b) { return b == '0' || b == '1'; }

    static bool decode(const uint8_t *p, unsigned n, const char *name, uint8_t &value) {
        const unsigned size = unsigned(strlen(name));
        // Vendor's string item (type 3), exactly one 68-byte record.
        if (n == 68 && p[0] == 3 && p[1] == size && p[2] == 1 && !p[3] &&
            !memcmp(p + 4, name, size) && zeros(p + 4 + size, 32 - size) &&
            boolean(p[36]) && zeros(p + 37, 31)) {
            value = p[36] - '0';
            return true;
        }
        // Vendor's proc reader also prints the response buffer as a C string.
        // Accept a single explicit key/value pair with only whitespace or zero padding.
        while (n && !p[n-1]) --n;
        unsigned i = 0;
        while (i < n && space(p[i])) ++i;
        if (n - i <= size || memcmp(p + i, name, size)) return false;
        i += size;
        if (p[i] != '=' && !space(p[i])) return false;
        while (i < n && space(p[i])) ++i;
        if (i < n && p[i] == '=') ++i;
        while (i < n && space(p[i])) ++i;
        if (i == n || !boolean(p[i])) return false;
        const uint8_t bit = p[i++] - '0';
        while (i < n && space(p[i])) ++i;
        if (i != n) return false;
        value = bit;
        return true;
    }
    bool active() const { return used && current < count; }
    bool expire(uint64_t now, bool sameOwner) {
        if (!active()) return false;
        if (!sameOwner || now < started || now - started >= batchMs) {
            for (; current < count; ++current) {
                Row &r = rows[current];
                if (!sameOwner) r.state = Changed;
                else if (r.state == Queued) r.state = Busy;
                else r.state = r.sawBody ? Unverified : TimedOut;
            }
            return true;
        }
        Row &r = rows[current];
        if (r.state == Pending && (now < r.sent || now - r.sent >= replyMs)) {
            r.state = r.sawBody ? Unverified : TimedOut;
            ++current;
            return true;
        }
        return false;
    }
    bool observe(const uint8_t *p, unsigned n, unsigned cap, uint8_t ring) {
        if (!active() || !p || n < 44 || n > cap || (ring != 1 && ring != 2) ||
            (p[3] >> 3) != 7 || (p[2] & 15) == 1 || (p[38] & 6) != 2) return false;
        Row &r = rows[current];
        if (r.state != Pending || p[37] != r.seq || (p[36] != 7 && p[36] != 1)) return false;
        const unsigned end = 32 + le16(p + 32);
        if (end < 44 || end > n || n-end > 3 || !zeros(p + end, n-end)) { ++r.malformed; return false; }
        if (p[36] == 1) {
            if (end != 52 || p[44] != 0x0e || !zeros(p + 45, 3)) return false;
            r.ack = true; r.ring = ring;
            r.status = le16(p + 48) | uint32_t(le16(p + 50)) << 16;
            if (!r.status) return false;
            r.state = Rejected;
            ++current;
            return true;
        }
        if (end < 56 || le16(p + 48) != 1) return false;
        const unsigned tlv = le16(p + 50), bytes = le16(p + 52);
        if (tlv < 8 || tlv > tagSize || end != 48 + tlv || bytes > tlv - 8) {
            ++r.malformed;
            return false;
        }
        r.elements = le16(p + 44); r.items = p[54]; r.bytes = bytes; r.ring = ring;
        r.rawSize = bytes < sizeof(r.raw) ? bytes : sizeof(r.raw);
        memcpy(r.raw, p + 56, r.rawSize);
        r.sawBody = true;
        const bool hex = r.elements <= 1 && r.items == 1 && bytes == 3 &&
                         p[56] == '0' && p[57] == 'x' && boolean(p[58]);
        if (hex) r.value = p[58] - '0';
        if (hex || (r.elements == 1 && r.items == 1 && decode(p + 56, bytes, key(current), r.value))) {
            r.state = Verified;
            ++current;
            return true;
        }
        return false; // allow a later valid reply, then report the captured diagnostic on timeout
    }
};
