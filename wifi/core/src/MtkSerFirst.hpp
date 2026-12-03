// SPDX-License-Identifier: ISC
#ifndef MTK_SER_FIRST_HPP
#define MTK_SER_FIRST_HPP
#include <stdint.h>

// One work-loop writer and an interrupt-time reader. A first STOP is retained
// through recovery. The interrupt path never waits for an interrupted writer.
struct MtkSerFirst {
    enum Stage : uint8_t { Setup, WaitingGrant, Grant, Baseline, SkuTx, SkuSubmitted,
        Readback, PowerPassed, PowerFailed, AuthSubmitting, AuthQueued, Teardown,
        RocAbort, StaRemove, BssDisconnect, Edca, Idle, Connected, Reload };
    struct Context { uint64_t owner=0, grant=0, detail=0; } slots[2];
    struct Observation { uint64_t atMs=0; uint32_t host=0, status=0; bool valid=false; Context context; } first;
    uint32_t version=0, state=0;

    void mark(uint32_t epoch, uint32_t attempt, uint64_t grant, Stage stage,
              uint8_t band, uint8_t ch, unsigned submitted, unsigned authTry) {
        const uint32_t next=__atomic_load_n(&version,__ATOMIC_SEQ_CST)+1;
        auto &slot=slots[next&1];
        const uint64_t detail=uint64_t(stage) | (uint64_t(band)<<8) | (uint64_t(ch)<<16) |
                              (uint64_t(submitted & 255)<<24) | (uint64_t(authTry & 255)<<32);
        __atomic_store_n(&slot.owner,(uint64_t(epoch)<<32)|attempt,__ATOMIC_SEQ_CST);
        __atomic_store_n(&slot.grant,grant,__ATOMIC_SEQ_CST);
        __atomic_store_n(&slot.detail,detail,__ATOMIC_SEQ_CST);
        __atomic_store_n(&version,next,__ATOMIC_SEQ_CST);
    }
    bool observe(uint64_t atMs, uint32_t host, uint32_t raw) {
        if (raw==0xffffffffu || host==0xffffffffu || !(host&(1u<<29)) || !(raw&4)) return false;
        uint32_t empty=0;
        if (!__atomic_compare_exchange_n(&state,&empty,1,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) return false;
        first.atMs=atMs; first.host=host; first.status=raw;
        const uint32_t published=__atomic_load_n(&version,__ATOMIC_SEQ_CST);
        const auto &slot=slots[published&1];
        first.context.owner=__atomic_load_n(&slot.owner,__ATOMIC_SEQ_CST);
        first.context.grant=__atomic_load_n(&slot.grant,__ATOMIC_SEQ_CST);
        first.context.detail=__atomic_load_n(&slot.detail,__ATOMIC_SEQ_CST);
        first.valid=published && published==__atomic_load_n(&version,__ATOMIC_SEQ_CST);
        __atomic_store_n(&state,2,__ATOMIC_RELEASE);
        return true;
    }
    bool ready() const {return __atomic_load_n(&state,__ATOMIC_ACQUIRE)==2;}
    static const char *stageName(uint8_t phase) {
        const char *const labels[]={"setup","waiting-grant","grant","baseline","sku-submit","sku-submitted",
            "readback","power-passed","power-failed","auth-submit","auth-queued","teardown","roc-abort",
            "sta-remove","bss-disconnect","edca","idle","connected","reload"};
        return phase<sizeof(labels)/sizeof(labels[0]) ? labels[phase] : "unknown";
    }
};
#endif
