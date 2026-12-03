#pragma once
#include <stdint.h>

// Five fixed-size records for the current run. The per-slot byte identifies
// a live row or remembers that a previous occupant retired in software.
template <unsigned Slots> struct MtkGatewayEchoTx {
    enum State : uint8_t { Empty, Submitted, Returned, SoftwareRetired, Ambiguous, RingReset };
    // Selected TXD control words only. TXP, addresses, payload and key bytes are never copied.
    struct Descriptor {
        uint32_t d0, d1, d2, d3, d5, d6;
    };
    struct Row {
        State state = Empty;
        uint16_t slot = 0;
        uint64_t submittedMs = 0, endedMs = 0;
        int8_t batch = -1, attempts = -1;
        bool hasDescriptor = false;
        Descriptor txd{};
    };
    Row rows[5]{};
    uint8_t slots[Slots]{};
    bool started = false;
    uint16_t wireId = 0;
    uint32_t epoch = 0, attempt = 0, round = 0;
    uint64_t firstMs = 0, lastEventMs = 0;
    uint16_t pendingCount = 0;
    // Refuse to attribute a delayed or reused 16-bit wire ID to another run
    // in this boot. One bit per ID, including IDs first observed mid-run.
    uint8_t usedIds[65536 / 8]{};
    static constexpr uint64_t windowMs = 12000, quietMs = 2000;
    struct Published {
        uint32_t revision = 0;
        uint64_t words[8]{};
    } published[5];
    struct Snapshot {
        Row row;
        uint16_t id;
        uint32_t fw, association, round;
    };
    uint32_t seen[5]{}; // Only the existing off-gate publisher accesses this.
    void changed(unsigned seq) {
        const Row &r = rows[seq];
        auto &p = published[seq];
        __atomic_fetch_add(&p.revision, 1u, __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[0], r.submittedMs, __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[1], r.endedMs, __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[2], uint64_t(epoch) << 32 | attempt, __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[3], uint64_t(wireId) << 40 | uint64_t(r.slot) << 24 |
                         uint64_t(r.state) << 16 | uint64_t(r.batch + 1) << 8 | unsigned(r.attempts + 1), __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[4], uint64_t(r.hasDescriptor) << 32 | round, __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[5], uint64_t(r.txd.d0) << 32 | r.txd.d1, __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[6], uint64_t(r.txd.d2) << 32 | r.txd.d3, __ATOMIC_SEQ_CST);
        __atomic_store_n(&p.words[7], uint64_t(r.txd.d5) << 32 | r.txd.d6, __ATOMIC_SEQ_CST);
        __atomic_fetch_add(&p.revision, 1u, __ATOMIC_SEQ_CST);
    }
    uint32_t snapshot(unsigned seq, Snapshot &out) const {
        const auto &p = published[seq];
        uint32_t revision = __atomic_load_n(&p.revision, __ATOMIC_SEQ_CST);
        if ((revision & 1) || revision == seen[seq]) return 0;
        uint64_t words[8];
        for (unsigned i = 0; i < 8; ++i) words[i] = __atomic_load_n(&p.words[i], __ATOMIC_SEQ_CST);
        if (revision != __atomic_load_n(&p.revision, __ATOMIC_SEQ_CST)) return 0;
        out.row.submittedMs = words[0]; out.row.endedMs = words[1];
        out.fw = uint32_t(words[2] >> 32); out.association = uint32_t(words[2]);
        out.id = uint16_t(words[3] >> 40); out.row.slot = uint16_t(words[3] >> 24);
        out.row.state = State(uint8_t(words[3] >> 16)); out.row.batch = int8_t(int(uint8_t(words[3] >> 8))-1);
        out.row.attempts = int8_t(int(uint8_t(words[3]))-1);
        out.round = uint32_t(words[4]);
        out.row.hasDescriptor = bool(words[4] >> 32);
        out.row.txd = {uint32_t(words[5] >> 32), uint32_t(words[5]),
                       uint32_t(words[6] >> 32), uint32_t(words[6]),
                       uint32_t(words[7] >> 32), uint32_t(words[7])};
        return revision;
    }
    static constexpr uint8_t stale = 0x80;

    static bool same6(const uint8_t *a, const uint8_t *b) {
        for (unsigned i = 0; i < 6; ++i) if (a[i] != b[i]) return false;
        return true;
    }
    static uint16_t be16(const uint8_t *p) { return uint16_t(unsigned(p[0]) << 8 | p[1]); }
    static bool matches(const uint8_t *frame, unsigned length, unsigned header,
                        const uint8_t *station, uint16_t &id, uint8_t &seq) {
        // Protected ToDS data produced by txFrame, carrying the exact
        // 56-byte ping payload length and run-specific pattern from ping -p.
        if ((header != 24 && header != 26) || length != header + 8 + 84 ||
            frame[0] != (header == 26 ? 0x88 : 0x08) || frame[1] != 0x41) return false;
        const uint8_t bssid[] = {0x02,0x58,0x28,0xd7,0x63,0x61};
        const uint8_t bridge[] = {0x00,0x58,0x28,0xd7,0x63,0x64};
        const uint8_t snap[] = {0xaa,0xaa,3,0,0,0};
        if (!same6(frame + 4, bssid) || !same6(frame + 10, station) || !same6(frame + 16, bridge) ||
            !same6(frame + header, snap) || be16(frame + header + 6) != 0x0800) return false;
        const uint8_t *ip = frame + header + 8;
        if (ip[0] != 0x45 || be16(ip+2) != 84 || (be16(ip+6) & 0xbfff) || ip[9] != 1 ||
            ip[12] != 192 || ip[13] != 168 || ip[14] != 50 || ip[15] < 2 ||
            ip[15] == 154 || ip[15] == 255 || ip[16] != 192 || ip[17] != 168 ||
            ip[18] != 50 || ip[19] != 1) return false;
        const uint8_t *echo = ip + 20;
        if (echo[0] != 8 || echo[1] != 0 || be16(echo+6) >= 5 ||
            echo[32] != 0x57 || echo[33] != 0x61 || echo[34] != 0x2b || echo[35] != 0x09) return false;
        id = be16(echo+4);
        seq = uint8_t(be16(echo+6));
        return true;
    }
    void submit(uint16_t id, unsigned seq, unsigned slot, uint64_t now, uint32_t fw, uint32_t association,
                const Descriptor *descriptor = nullptr) {
        if (seq >= 5 || slot >= Slots) return;
        if (!started || id != wireId) {
            const uint8_t bit = uint8_t(1u << (id % 8));
            uint8_t &used = usedIds[id / 8];
            if (used & bit) return;
            used |= bit;
            if (seq != 0 || (started && (pendingCount || now < firstMs || now - firstMs <= windowMs ||
                                          now < lastEventMs || now - lastEventMs < quietMs))) return;
            started = true; wireId = id; epoch = fw; attempt = association; firstMs = now; ++round;
            // Prior rows have no tokens awaiting attribution. Retain the stale
            // slot quarantine, revision counters and ID history across rounds.
            for (unsigned i = 0; i < 5; ++i) {
                rows[i] = Row{};
                if (i != 0) changed(i); // seq 0 is published below with its submission.
            }
        }
        if (epoch != fw || association != attempt || now < firstMs || now - firstMs > windowMs) return;
        if (now > lastEventMs) lastEventMs = now;
        Row &r = rows[seq];
        if (r.state != Empty) {
            // Distinct submissions of the same sequence make its result
            // ambiguous. Continue waiting for each clean slot to drain.
            if (!slots[slot]) { slots[slot] = uint8_t(seq + 1); ++pendingCount; }
            r.state = Ambiguous; r.endedMs = now; r.batch = r.attempts = -1;
            r.hasDescriptor = false; r.txd = {};
            changed(seq); return;
        }
        r.slot = uint16_t(slot); r.submittedMs = now;
        if (slots[slot] != 0) {
            r.state = Ambiguous;
            changed(seq); return;
        }
        r.state = Submitted; slots[slot] = uint8_t(seq + 1); ++pendingCount;
        if (descriptor) { r.txd = *descriptor; r.hasDescriptor = true; }
        changed(seq);
    }
    bool pending(unsigned slot) const { return slot < Slots && slots[slot] > 0 && slots[slot] <= 5; }
    void end(unsigned slot, State state, uint64_t now, int batch = -1, int attempts = -1) {
        if (!pending(slot)) return;
        const unsigned seq = slots[slot]-1;
        Row &r = rows[seq];
        slots[slot] = 0; --pendingCount;
        if (now > lastEventMs) lastEventMs = now;
        if (r.state == Ambiguous) return;
        r.state = state; r.endedMs = now; r.batch = int8_t(batch); r.attempts = int8_t(attempts);
        changed(seq);
    }
    void retire(unsigned slot, uint64_t now) {
        if (slot >= Slots) return;
        end(slot, SoftwareRetired, now);
        // Ordinary tokens are recycled slot indices. A late TX_FREE cannot
        // identify the occupant after software reclaimed this slot.
        slots[slot] = stale;
    }
    void ringReset(uint64_t now) {
        for (unsigned i = 0; i < Slots; ++i) {
            end(i, RingReset, now);
            slots[i] = 0;
        }
    }
    static const char *name(State state) {
        switch (state) {
        case Submitted: return "submitted";
        case Returned: return "token-returned";
        case SoftwareRetired: return "software-retired";
        case RingReset: return "ring-reset";
        case Ambiguous: return "ambiguous";
        default: return "empty";
        }
    }
};
