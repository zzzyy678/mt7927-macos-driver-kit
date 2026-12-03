// SPDX-License-Identifier: ISC
#ifndef MTK_HOT_DIAG_H
#define MTK_HOT_DIAG_H
#include <stdint.h>

// Transport only: the existing producers retain all parsing, counter and reset policy.
// noteEvent can also run off-gate during bring-up/reload, so the work-loop gate alone
// cannot protect this cache. Every shared field is accessed atomically, without a
// lock, allocation, retry loop or dependence on the monitored work-loop gate.
// Values are individually coherent, NOT a transaction across TX_DONE properties
// (the old four setNum calls were not one either). A racing update can produce a
// mixed sample; the next publication after writers quiesce converges to all values.
class MtkHotDiag {
public:
    enum : uint32_t { TXD2 = 1, TF_FAIL = 2, TX_DONE = 4 };
    struct Snapshot {
        uint32_t seen = 0, txD2 = 0, tfFail = 0;
        uint32_t data = 0, mgmt = 0, first = 0, last = 0;
    };
    void txD2Bits(uint32_t value) {
        __atomic_store_n(&txD2_, value, __ATOMIC_RELEASE);
        __atomic_fetch_or(&seen_, TXD2, __ATOMIC_RELEASE);
    }
    // setNum historically defaults to 32 bits, even for the packed uint64 input.
    // Retain that truncation AND the original overlapping OR (not byte masking).
    void tfFailClasses(uint64_t value) {
        __atomic_store_n(&tfFail_, (uint32_t)value, __ATOMIC_RELEASE);
        __atomic_fetch_or(&seen_, TF_FAIL, __ATOMIC_RELEASE);
    }
    void txDone(uint32_t data, uint32_t mgmt, uint32_t first, uint32_t last) {
        __atomic_store_n(&data_, data, __ATOMIC_RELEASE);
        __atomic_store_n(&mgmt_, mgmt, __ATOMIC_RELEASE);
        __atomic_store_n(&first_, first, __ATOMIC_RELEASE);
        __atomic_store_n(&last_, last, __ATOMIC_RELEASE);
        __atomic_fetch_or(&seen_, TX_DONE, __ATOMIC_RELEASE);
    }
    Snapshot snapshot() const {
        Snapshot s;
        s.seen = __atomic_load_n(&seen_, __ATOMIC_ACQUIRE);
        s.txD2 = __atomic_load_n(&txD2_, __ATOMIC_ACQUIRE);
        s.tfFail = __atomic_load_n(&tfFail_, __ATOMIC_ACQUIRE);
        s.data = __atomic_load_n(&data_, __ATOMIC_ACQUIRE);
        s.mgmt = __atomic_load_n(&mgmt_, __ATOMIC_ACQUIRE);
        s.first = __atomic_load_n(&first_, __ATOMIC_ACQUIRE);
        s.last = __atomic_load_n(&last_, __ATOMIC_ACQUIRE);
        return s;
    }
    // Only the serial tickWatchThread consumer calls take(). These rate-limit
    // fields are consumer-owned, never shared with producers. Use wall uptime,
    // not ticks: diagnostics must still publish when the monitored tick freezes.
    bool take(uint64_t nowMs, Snapshot &out) {
        if (published_ && nowMs - publishedAtMs_ < 1000) return false;
        out = snapshot();
        if (!out.seen) return false;
        publishedAtMs_ = nowMs;
        published_ = true;
        return true;
    }
private:
    static_assert(__atomic_always_lock_free(sizeof(uint32_t), nullptr), "hot diagnostics need lock-free 32-bit atomics");
    uint32_t seen_ = 0, txD2_ = 0, tfFail_ = 0;
    uint32_t data_ = 0, mgmt_ = 0, first_ = 0, last_ = 0;
    uint64_t publishedAtMs_ = 0;
    bool published_ = false;
};
#endif
