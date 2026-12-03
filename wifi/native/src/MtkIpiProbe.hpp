// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <stdio.h>
#endif

// A single UNI 0x36/tag 2 SET per firmware boot. The RX work loop must check
// continuous radio ownership since submission. Sequence-zero reports carry
// neither a transaction ID nor a channel. Never run beside another IPI user.
struct MtkIpiProbe {
    enum Phase { Idle, Waiting, Complete, TimedOut, Cancelled, Rejected, Invalid };
    enum Quality { NoReport, Counts, Empty, EmptyIndex, Sentinel, Duplicate, Unexpected };
    static constexpr unsigned requestSize = 56, windowMs = 3000;
    Phase phase = Idle;
    Quality quality = NoReport;
    bool ackSeen = false, reportSeen = false;
    uint32_t ackStatus = 0, bins[2][11]{};
    uint64_t totals[2]{}, sentAt = 0, reportMs = 0, ackMs = 0;
    unsigned malformed = 0, duplicates = 0, unowned = 0;

    static bool request(uint8_t (&p)[requestSize], uint8_t seq) {
        memset(p, 0, sizeof(p));
        if (!seq || seq > 15) return false;
        p[0] = requestSize; p[3] = 0x41; p[5] = 0x40;
        p[32] = requestSize - 32; p[34] = 0x36; p[37] = 0xa0;
        p[39] = seq; p[43] = 7; // UNI | SET | ACK
        p[52] = 2; p[54] = 4;
        return true;
    }
    bool canArm() const { return phase == Idle && !unowned; }
    // The caller checks canArm() and submits on the same RX work loop.
    bool arm(uint8_t seq, uint64_t now) {
        if (!canArm() || !seq || seq > 15) return false;
        sentAt = now;
        __atomic_store_n(&pendingSeq, seq, __ATOMIC_RELAXED);
        phase = Waiting;
        return true;
    }
    bool active() const { return phase == Waiting; }
    bool reserved(uint8_t seq) const {
        return seq && __atomic_load_n(&pendingSeq, __ATOMIC_RELAXED) == seq;
    }
    void cancel() { if (active()) finish(Cancelled); }
    void tick(uint64_t now, bool sameOwner) {
        if (!active()) return;
        if (!sameOwner || now < sentAt) finish(Cancelled);
        else if (now - sentAt >= windowMs) finish(TimedOut);
    }

    bool observe(const uint8_t *p, unsigned n, unsigned cap, uint8_t ring,
                 uint64_t now, bool sameOwner) {
        tick(now, sameOwner);
        if (!p || n < 44 || n > cap || (ring != 1 && ring != 2) ||
            (p[3] >> 3) != 7 || (p[2] & 15) == 1) return false;
        if (p[36] == 1 && (p[38] & 6) == 2 && reserved(p[37]) &&
            n >= 48 && le32(p + 44) == 0x36) {
            if (!extent(p, n, 52)) { ++malformed; return true; }
            ackSeen = true;
            ackMs = now - sentAt;
            ackStatus = le32(p + 48);
            __atomic_store_n(&pendingSeq, uint8_t(0), __ATOMIC_RELAXED);
            if (ackStatus) finish(Rejected);
            else if (reportSeen) finish(quality == Counts ? Complete : Invalid);
            return true;
        }
        if (p[36] != 0x36 || p[37] || (p[38] & 6) != 6) return false;
        if (!extent(p, n, 140) || le32(p + 44) != 0 || le32(p + 48) != 0x005c0002) {
            if (active() || phase == Complete) ++malformed;
            return active();
        }
        if (!active()) {
            // Receiving a sequence-zero report before our only command rules
            // out exclusive ownership. A second report in the same completed
            // window also makes attribution of the first ambiguous.
            if (phase == Complete && sameOwner && now >= sentAt && now - sentAt < windowMs) {
                ++duplicates;
                quality = Duplicate;
                finish(Invalid);
            } else ++unowned;
            return false;
        }
        if (reportSeen) {
            ++duplicates;
            quality = Duplicate;
        } else {
            reportSeen = true;
            reportMs = now - sentAt;
            quality = Counts;
            for (unsigned index = 0; index < 2; ++index) {
                for (unsigned i = 0; i < 11; ++i) {
                    const uint32_t count = le32(p + 52 + 4 * (11 * index + i));
                    bins[index][i] = count;
                    if (count == UINT32_MAX) quality = Sentinel;
                    else totals[index] += count;
                }
            }
            if (quality == Counts && (!totals[0] || !totals[1]))
                quality = totals[0] || totals[1] ? EmptyIndex : Empty;
            // A packet already queued before transmission cannot be ours.
            if (reportMs == 0) quality = Unexpected;
        }
        if (ackSeen) finish(quality == Counts ? Complete : Invalid);
        return true;
    }

    void format(char *out, unsigned room) const {
        if (!out || !room) return;
        static constexpr const char *phases[] =
            {"idle","waiting","complete","timeout","cancelled","ack-rejected","invalid"};
        static constexpr const char *qualities[] =
            {"none","counts","all-zero","empty-index","sentinel","duplicate","unexpected-time"};
        const int used = snprintf(out, room,
            "phase=%s ack_seen=%u ack_status=0x%08x ack_ms=%llu report_seen=%u "
            "report_ms=%llu quality=%s malformed=%u duplicate=%u unowned=%u "
            "sum0=%llu sum1=%llu",
            phases[phase], unsigned(ackSeen), unsigned(ackStatus), (unsigned long long)ackMs,
            unsigned(reportSeen), (unsigned long long)reportMs, qualities[quality], malformed,
            duplicates, unowned, (unsigned long long)totals[0], (unsigned long long)totals[1]);
        if (!reportSeen || used < 0 || unsigned(used) >= room) return;
        unsigned pos = unsigned(used);
        for (unsigned index = 0; index < 2; ++index) {
            const uint32_t *b = bins[index];
            const int added = snprintf(out + pos, room - pos,
                " bins%u=%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u", index,
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10]);
            if (added < 0 || unsigned(added) >= room - pos) return;
            pos += unsigned(added);
        }
    }

private:
    uint8_t pendingSeq = 0;
    void finish(Phase next) {
        __atomic_store_n(&pendingSeq, uint8_t(0), __ATOMIC_RELAXED);
        phase = next;
    }
    static uint32_t le32(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    static bool extent(const uint8_t *p, unsigned n, unsigned end) {
        if (n < end || n - end > 3 || 32u + p[32] + (unsigned(p[33]) << 8) != end) return false;
        for (unsigned i = end; i < n; ++i) if (p[i]) return false;
        return true;
    }
};
