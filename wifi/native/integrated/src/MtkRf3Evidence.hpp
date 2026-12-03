// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

enum class Rf3Read : uint8_t { Ok, NoGate, Busy, Error, Revoked, InvalidRows, Attach };
struct MtkRf3Evidence {
    struct Query {
        uint32_t calls = 0, busy = 0, positive = 0, last = 0;
    };
    Query queries[6] = {};
    uint32_t setters = 0, lastInput = 0, forwarded = 0, successes = 0;
    uint32_t revision = 0, published = ~uint32_t(0);
    int32_t lastCoreRc = 0;

    static void increment(uint32_t &field) { __atomic_fetch_add(&field, 1u, __ATOMIC_RELAXED); }
    static uint32_t read(const uint32_t &field) { return __atomic_load_n(&field, __ATOMIC_RELAXED); }
    void updated() { __atomic_fetch_add(&revision, 1u, __ATOMIC_RELEASE); }
    void received(const uint8_t *bytes) {
        const uint32_t raw = (uint32_t(bytes[0]) << 8) | bytes[1];
        __atomic_store_n(&lastInput, raw, __ATOMIC_RELAXED);
        increment(setters);
        updated();
    }
    void sent(int rc) {
        __atomic_store_n(&lastCoreRc, rc, __ATOMIC_RELAXED);
        increment(forwarded);
        if (!rc) increment(successes);
        updated();
    }
    void reply(unsigned slot, Rf3Read status, unsigned flags, unsigned result) {
        // Real interface slots or controller command IDs; keep these six counters separate.
        unsigned index;
        switch (slot) {
        case 0x216: index = 0; break;
        case 0xc: index = 1; break;
        case 477: index = 2; break;
        case 496: index = 3; break;
        case 483: index = 4; break;
        case 530: index = 5; break;
        default: return;
        }
        auto &q = queries[index];
        __atomic_store_n(&q.last, (result << 16) | ((flags & 0xff) << 8) | uint32_t(status), __ATOMIC_RELAXED);
        increment(q.calls);
        if (status == Rf3Read::Busy) increment(q.busy);
        if (result) increment(q.positive);
        updated();
    }
};
static_assert(__atomic_always_lock_free(sizeof(uint32_t), nullptr), "RF3 evidence needs lock-free words");
