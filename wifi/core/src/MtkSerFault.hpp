// SPDX-License-Identifier: ISC
#ifndef MTK_SER_FAULT_HPP
#define MTK_SER_FAULT_HPP
#include <stdint.h>

// Sticky MT6639 N9/WFDMA error status. Reading these fixed BAR words does not
// clear them. The host does not write the W1C status or any selector.
struct MtkSerFault {
    enum Point : unsigned { Setup, Power, BeforeAuth, Auth1, Auth2, Stop, End, Count };
    struct Sample { uint32_t state=0; uint64_t owner=0,grant=0,begin=0,end=0; bool ownerValid=false; uint32_t words[5]={}; };
    Sample samples[Count];
    uint64_t firstOwner=0; bool started=false; // work-loop writer only
    uint32_t published=0; // watchdog thread only
    void begin(uint64_t owner) {if (!started) {firstOwner=owner;started=true;}}
    bool owns(uint64_t owner) const {return started && firstOwner==owner;}
    static const char *property(unsigned n) {
        const char *const names[]={"MtkSerFaultSetup","MtkSerFaultPower","MtkSerFaultBeforeAuth",
            "MtkSerFaultAuth1","MtkSerFaultAuth2","MtkSerFaultStop","MtkSerFaultEnd"};
        return n<Count ? names[n] : "";
    }
    template<class Clock,class Read>
    void capture(Point n, bool valid, uint64_t owner, uint64_t grant, Clock now, Read read) {
        auto &s=samples[n];
        uint32_t empty=0;
        if(!__atomic_compare_exchange_n(&s.state,&empty,1,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) return;
        s.ownerValid=valid; s.owner=owner; s.grant=grant; s.begin=now();
        // MT6639 fixed PCI mappings and CODA. PLE+304/308, PSE+34/38,
        // WFDMA host MCU DMA0+1e8 (TX/RX timeout bits 0/1).
        const uint32_t regs[]={0x8304,0x8308,0xc034,0xc038,0xd41e8};
        for(unsigned i=0;i<5;i++)s.words[i]=read(regs[i]);
        s.end=now();
        __atomic_store_n(&s.state,2,__ATOMIC_RELEASE);
    }
    static bool ready(const Sample &s){return __atomic_load_n(&s.state,__ATOMIC_ACQUIRE)==2;}
};
#endif
