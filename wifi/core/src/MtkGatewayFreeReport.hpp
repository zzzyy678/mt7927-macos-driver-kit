// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// Evidence for the marked ordinary TX token. The hardware version, P/H words
// and ID half are preserved even when a host-side interpretation changes.
struct MtkGatewayFreeReport {
    static constexpr unsigned seqCount = 5, maxWords = 16;
    struct Row {
        uint32_t id, epoch, attempt, round, slot, word, half, received;
        uint32_t dw0, dw1, pCount, p1Word, p1, p2Word, p2, hWord, h, first, count, raw[maxWords];
    };
    static constexpr unsigned wordCount = sizeof(Row) / sizeof(uint32_t);
    static_assert(sizeof(Row) == (19 + maxWords) * sizeof(uint32_t), "fixed word record");
    struct Published {
        uint32_t revision = 0, words[wordCount]{};
    } published[seqCount]{};
    uint32_t seen[seqCount]{};

    static uint32_t leWord(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }

    // RX writer, only while the current association owns a single live probe.
    void save(unsigned seq, unsigned id, unsigned epoch, unsigned attempt, unsigned round, unsigned slot,
              const uint8_t *packet, unsigned length, unsigned offset, unsigned half) {
        if (seq >= seqCount || !packet || length < 12 || offset < 8 || (offset & 3) ||
            offset > length - 4 || half > 1) return;
        Row row{};
        row.id = id; row.epoch = epoch; row.attempt = attempt; row.round = round;
        row.slot = slot; row.word = offset / 4; row.half = half; row.received = length;
        row.dw0 = leWord(packet); row.dw1 = leWord(packet + 4);
        const unsigned declared = row.dw0 & 0xffffu;
        const unsigned end = (declared < length ? declared : length) / 4;
        // Keep the full message when possible. Otherwise center on the matched
        // ID and shift at either edge. Never use DMA padding as a report word.
        if (row.word < end) {
            // Save the first two P words and the most recent H before the ID,
            // including their original positions even if the local window clips them.
            for (unsigned i = 2; i < row.word; ++i) {
                uint32_t raw = leWord(packet + 4 * i);
                if (raw & (1u << 31)) {
                    if (++row.pCount == 1) { row.p1Word = i; row.p1 = raw; }
                    else if (row.pCount == 2) { row.p2Word = i; row.p2 = raw; }
                } else if (raw & (1u << 30)) { row.hWord = i; row.h = raw; }
            }
            row.count = end - 2 < maxWords ? end - 2 : maxWords;
            row.first = row.word > 2 + maxWords/2 ? row.word - maxWords/2 : 2;
            if (row.first > end - row.count) row.first = end - row.count;
            for (unsigned i = 0; i < row.count; ++i)
                row.raw[i] = leWord(packet + 4 * (row.first + i));
        }
        auto &p = published[seq];
        __atomic_fetch_add(&p.revision, 1u, __ATOMIC_SEQ_CST);
        for (unsigned i = 0; i < wordCount; ++i) {
            uint32_t v;
            __builtin_memcpy(&v, reinterpret_cast<const uint8_t *>(&row) + i * 4, sizeof(v));
            __atomic_store_n(&p.words[i], v, __ATOMIC_SEQ_CST);
        }
        __atomic_fetch_add(&p.revision, 1u, __ATOMIC_SEQ_CST);
    }

    // Off-gate publisher. A concurrent replacement is read on the next tick.
    uint32_t snapshot(unsigned seq, Row &row) const {
        const auto &p = published[seq];
        const uint32_t rev = __atomic_load_n(&p.revision, __ATOMIC_SEQ_CST);
        if ((rev & 1u) || rev == seen[seq]) return 0;
        for (unsigned i = 0; i < wordCount; ++i) {
            const uint32_t v = __atomic_load_n(&p.words[i], __ATOMIC_SEQ_CST);
            __builtin_memcpy(reinterpret_cast<uint8_t *>(&row) + i * 4, &v, sizeof(v));
        }
        return rev == __atomic_load_n(&p.revision, __ATOMIC_SEQ_CST) ? rev : 0;
    }
};
