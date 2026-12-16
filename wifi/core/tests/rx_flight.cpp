#include <initializer_list>
#include "MtkRxFlight.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
using F=MtkRxFlight;
int main() {
    F f{};
    static uint32_t d[1536*4], backup[1536*4];
    F::Row r;
    assert(!f.ring[0].read(r));
    for (unsigned i=0;i<1536;i++) d[4*i+1]=2048u<<16;
    for (unsigned n=0;n<1536;n++) {
        f.w.mask=0;
        const auto head=n?n-1:1535;
        d[4*head+1]=1u<<31;
        for(unsigned delta:{0u,128u,256u,512u,1024u})
            d[4*((n+delta)%1536)+1]=1u<<31;
        memcpy(backup,d,sizeof(d));
        f.probe(d,1536,n,head,2048);
        assert(!memcmp(backup,d,sizeof(d)) && f.w.mask==31 && !f.w.unexpected);
        for(unsigned delta:{0u,128u,256u,512u,1024u})
            d[4*((n+delta)%1536)+1]=2048u<<16;
        f.w.mask=0;
        f.probe(d,1536,n,head,2048);
        assert(!f.w.mask && !f.w.unexpected);
        d[4*head+1]=2048u<<16;
    }
    f.probe(nullptr,1536,0,1535,2048);
    f.probe(d,1536,0,0,2048);
    f.probe(d,1536,1536,0,2048);
    f.probe(d,512,0,511,2048);
    f.probe(d,1536,0,1535,4096);
    d[1]=0; f.probe(d,1536,0,1535,2048);
    assert(f.w.unexpected==6);
    f.interrupt(0xffffffffu); f.interrupt(0x1000); f.interrupt(0x5000); f.interrupt(0xa000);
    for(unsigned i=0;i<100;i++) {
        f.enter(1000+i+(i>=40?17:0),0,2,108,108,97,1);
        assert(f.drained(i==43?256:0,i==42,i==44)==(i==99));
    }
    f.commit(1100,12,8,1,4,7,6,900);
    assert(f.ring[1].read(r) && r.words[F::PeakDrain]==256 && r.words[F::PeakGap]==18);
    assert(r.words[F::FullDrains]==1 && r.words[F::LastRx]==1059 && r.words[F::LastMain]==1060);
    assert(r.words[F::LastBad]==1061 && r.words[F::Unexpected]==0);
    for (unsigned i=0;i<4;i++) assert(r.words[F::Irq4+i]==(i?1u:2u));
    f.enter(1117,0,2,108,108,97,1);
    assert(f.w.peak==0 && f.w.lastMain==1060);
    f.enter(1120,0,2,109,109,97,1);
    assert(!f.w.lastMain && !f.w.gap);
    f.drained(8,true,true);
    f.enter(1121,0,2,109,109,97,3);
    assert(!f.w.samples && !f.w.lastBad);
    f.drained(8,true,true);
    f.leave(); assert(!f.w.samples && !f.w.lastRx);
    f.enter(1000,1,4,0,0,97,0);
    f.leave();
    f.enter(4000,1,4,0,0,97,0);
    assert(f.w.gap==0);
    f.enter(0xfffffffeu,1,4,173,173,97,1);
    f.enter(3,1,4,173,173,97,1);
    assert(f.w.gap==5);
    for(unsigned i=0;i<8;i++) f.commit(100,1,2,3,4,5,6,7);
    assert(f.ring[1].read(r) && r.words[F::Serial]==9 && r.words[F::Firmware]==1);
    f.ring[1].version|=1;
    assert(!f.ring[1].read(r));
    puts("PASS rx flight wrap, vacant slot, no writes, scope, IRQ, gap, bounded publication");
}
