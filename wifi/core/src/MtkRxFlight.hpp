// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>

// Work-loop sampling of the existing coherent descriptor storage. No ring
// writes, register accesses, data buffer access or firmware traffic here.
struct MtkRxFlight {
    enum Column : unsigned {
        Serial, At, Ticks, Firmware, Attempt, Grant, Token, Channel, Flags,
        Main, Empty, Mcu, Tx, Rx, Bad, Beacon, Irq4, Irq5, Irq6, Irq7,
        PeakDrain, FullDrains, PeakGap, ReadyMask, Unexpected, LastMain, LastRx, LastBad, Count
    };
    static constexpr unsigned slots=8, step=100;
    struct Row { uint32_t words[Count]{}; };
    struct Slot {
        uint32_t version=0;
        Row value;
        // The gate alone produces. The off-gate publisher skips a busy slot.
        void write(const Row &row) {
            __atomic_add_fetch(&version,1u,__ATOMIC_SEQ_CST);
            for (unsigned i=0;i<Count;i++)
                __atomic_store_n(&value.words[i],row.words[i],__ATOMIC_SEQ_CST);
            __atomic_add_fetch(&version,1u,__ATOMIC_SEQ_CST);
        }
        bool read(Row &r) const {
            const auto v=__atomic_load_n(&version,__ATOMIC_SEQ_CST);
            if (!v || (v&1u)) return false;
            for (unsigned i=0;i<Count;i++) r.words[i]=__atomic_load_n(&value.words[i],__ATOMIC_SEQ_CST);
            return __atomic_load_n(&version,__ATOMIC_SEQ_CST)==v;
        }
    } ring[slots];
    // Minimal TX evidence in the same RX window. Published separately as
    // MtkTxFlight0..7 so the existing MtkRxFlight0..7 v1 schema is untouched.
    // Column order is the parser contract; all values are uint32 modulo 2^32.
    enum TxColumn : unsigned {
        TxSerial, TxAt, TxTicks, TxFirmware, TxAttempt, TxGrant, TxToken, TxChannel, TxFlags,
        TxReads, TxBad, TxLastReadAt, TxLastReadTicks,
        TxFirstDma, TxLastDma, TxProgress, TxWraps,
        TxHead, TxInFlight, TxFree, TxMaxInFlight, TxHeadBusy,
        TxQueued, TxFreed, TxLostFree, TxStall, TxCapped, TxRingFull, TxFreeEvents,
        TxNowInFlight, TxRingN, TxCount
    };
    // Same producer, serial and version as TxRow. Keep the 31 published v1
    // words unchanged. Peer groups count eligible data, not individual ACKs.
    enum StatusColumn : unsigned {
        Headers, FailedHeaders, Attempts, BadVersion, PeerGroups, FailedPeerGroups, StatusCount
    };
    struct TxRow { uint32_t words[TxCount]{}; uint32_t status[StatusCount]{}; };
    struct TxSlot {
        uint32_t version=0;
        TxRow value;
        void write(const TxRow &row) {
            __atomic_add_fetch(&version,1u,__ATOMIC_SEQ_CST);
            for (unsigned i=0;i<TxCount;i++)
                __atomic_store_n(&value.words[i],row.words[i],__ATOMIC_SEQ_CST);
            for (unsigned i=0;i<StatusCount;i++)
                __atomic_store_n(&value.status[i],row.status[i],__ATOMIC_SEQ_CST);
            __atomic_add_fetch(&version,1u,__ATOMIC_SEQ_CST);
        }
        bool read(TxRow &r) const {
            const auto v=__atomic_load_n(&version,__ATOMIC_SEQ_CST);
            if (!v || (v&1u)) return false;
            for (unsigned i=0;i<TxCount;i++) r.words[i]=__atomic_load_n(&value.words[i],__ATOMIC_SEQ_CST);
            for (unsigned i=0;i<StatusCount;i++) r.status[i]=__atomic_load_n(&value.status[i],__ATOMIC_SEQ_CST);
            return __atomic_load_n(&version,__ATOMIC_SEQ_CST)==v;
        }
    } txRing[slots];
    uint32_t irq[4]{}, published[slots]{}, publishedTx[slots]{};
    // Bits 12..15 in MT7927 host IRQ status, counted per observed assertion.
    // Coalesced interrupts need not correspond one for one with packets.
    void interrupt(uint32_t status) {
        if (status==0xffffffffu) return;
        for (unsigned i=0;i<4;i++)
            if (status & (1u<<(12+i))) __atomic_add_fetch(&irq[i],1u,__ATOMIC_RELAXED);
    }
    struct Window {
        uint32_t time=0, fw=0, attempt=0, token=0, flags=0, channel=0;
        uint64_t grant=0;
        unsigned samples=0;
        uint32_t peak=0, full=0, gap=0, mask=0, unexpected=0;
        uint32_t lastMain=0,lastRx=0,lastBad=0;
        bool active=false;
        // TX evidence accumulated only from valid calls to txSlotReady's
        // existing DMA-index read. No read => reads stays 0 (not a stall).
        struct TxWindow {
            uint32_t reads=0,bad=0,lastReadAt=0,lastReadTicks=0;
            uint32_t firstDma=0,lastDma=0,progress=0,wraps=0;
            uint32_t head=0,inFlight=0,free=0,maxInFlight=0,headBusy=0,n=0;
            bool have=false;
        } tx;
    } w;
    struct TxTotals {
        uint32_t queued=0,freed=0,lostFree=0,stall=0,capped=0,ringFull=0,freeEvents=0,inFlight=0;
        uint32_t headers=0,failedHeaders=0,attempts=0,badVersion=0,peerGroups=0,failedPeerGroups=0;
    };
    uint32_t serial=0;
    void leave() { w=Window{}; }
    void enter(uint32_t now,uint32_t fw,uint32_t attempt,uint64_t grant,uint32_t token,
               uint32_t channel,uint32_t flags) {
        if (w.fw!=fw || w.attempt!=attempt || w.grant!=grant || w.token!=token ||
            w.channel!=channel || w.flags!=flags) {
            w=Window{};
            w.fw=fw; w.attempt=attempt; w.grant=grant; w.token=token;
            w.channel=channel; w.flags=flags;
        }
        w.active=true;
        if (w.time && now-w.time>w.gap) w.gap=now-w.time;
        w.time=now;
    }
    // Reuse the DMA index already read by txSlotReady. Work-loop only; no
    // MMIO, allocation, lock, new timestamp or tick-side read. Invalid reads
    // increment TxBad and never update First/Last/Progress or count as reads.
    void txObserve(uint32_t ticks,uint32_t n,uint32_t head,uint32_t dma,bool headBusy,
                   uint32_t inFlight) {
        if (!w.active) return;
        if (n<2u || n>65535u || head>=n || dma>=n || (w.tx.have && w.tx.n!=n)) { ++w.tx.bad; return; }
        auto &x=w.tx;
        if (!x.have) {
            x.have=true; x.n=n; x.firstDma=dma; x.lastDma=dma;
            x.progress=0; x.wraps=0;
        } else {
            const uint32_t delta=dma >= x.lastDma ? dma-x.lastDma : dma+n-x.lastDma;
            if (delta) {
                x.progress+=delta;
                if (dma<x.lastDma) ++x.wraps;
                x.lastDma=dma;
            }
        }
        ++x.reads;
        x.head=head;
        x.inFlight=inFlight;
        x.free=dma > head ? dma-head-1u : dma+n-head-1u;
        if (inFlight>x.maxInFlight) x.maxInFlight=inFlight;
        x.headBusy=headBusy?1u:0u;
        x.lastReadAt=w.time;
        x.lastReadTicks=ticks;
    }
    // Sample five armed descriptors before normal draining. Bit k means
    // DONE was seen at least once at that offset, not simultaneous depth.
    void probe(const volatile uint32_t *words,unsigned size,unsigned tail,unsigned head,
               unsigned bytes) {
        if (!words || size!=1536 || tail>=size || head>=size || bytes!=2048 ||
            (head+1==size ? 0 : head+1)!=tail) { ++w.unexpected; return; }
        constexpr unsigned offsets[]={0,128,256,512,1024};
        for (unsigned i=0;i<5;i++) {
            const unsigned j=tail+offsets[i], pos=j<size ? j : j-size;
            const uint32_t ctrl=words[4*pos+1];
            if (ctrl & (1u<<31)) w.mask|=1u<<i;
            else if (!i && ctrl!=(bytes<<16)) ++w.unexpected;
        }
    }
    bool drained(uint32_t released,bool rx,bool bad) {
        if (released>w.peak) w.peak=released;
        if (released>=256) ++w.full;
        if (released) w.lastMain=w.time;
        if (rx) w.lastRx=w.time;
        if (bad) w.lastBad=w.time;
        return ++w.samples>=step;
    }
    void commit(uint32_t ticks,uint32_t main,uint32_t empty,uint32_t mcu,
                uint32_t tx,uint32_t rx,uint32_t bad,uint32_t beacon,
                const TxTotals *tt=nullptr) {
        if (++serial==0) ++serial;
        Row row{{serial,w.time,ticks,w.fw,w.attempt,uint32_t(w.grant),w.token,w.channel,w.flags,
                 main,empty,mcu,tx,rx,bad,beacon,0,0,0,0,w.peak,w.full,w.gap,w.mask,w.unexpected,
                 w.lastMain,w.lastRx,w.lastBad}};
        for(unsigned i=0;i<4;i++) row.words[Irq4+i]=__atomic_load_n(&irq[i],__ATOMIC_RELAXED);
        ring[serial%slots].write(row);
        if (tt && w.active) {
            const auto &x=w.tx;
            TxRow tr{{serial,w.time,ticks,w.fw,w.attempt,uint32_t(w.grant),w.token,w.channel,w.flags,
                      x.reads,x.bad,x.lastReadAt,x.lastReadTicks,
                      x.firstDma,x.lastDma,x.progress,x.wraps,
                      x.head,x.inFlight,x.free,x.maxInFlight,x.headBusy,
                      tt->queued,tt->freed,tt->lostFree,tt->stall,tt->capped,tt->ringFull,
                      tt->freeEvents,tt->inFlight,x.n},
                     {tt->headers,tt->failedHeaders,tt->attempts,tt->badVersion,tt->peerGroups,tt->failedPeerGroups}};
            txRing[serial%slots].write(tr);
            w.tx=Window::TxWindow{};
        }
        w.samples=w.peak=w.full=w.gap=w.mask=w.unexpected=0;
    }
};
