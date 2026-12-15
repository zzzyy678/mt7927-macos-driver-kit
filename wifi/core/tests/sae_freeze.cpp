// SPDX-License-Identifier: ISC
#include <cassert>
#include <cstring>
#include "MtkSaeHome.hpp"
#include "MtkRxWatch.h"

int main() {
    // 5 GHz: the first mixed interval still had 82 MPDUs, then the
    // next MIB reply confirmed the stall before the second watchdog tick.
    for (int i=0; i<19; ++i) {
        MtkLmacMib x{};
        x.serial=62; x.received=126185; x.values[2]=102117; x.values[5]=55957;
        x.recordFifo(10,1);
        x.serial++; x.received=127184; x.values[1]=306; x.values[2]+=82; x.values[5]+=3;
        x.hostRing=143161;
        x.recordFifo(10,1);
        assert(!x.fifoRise);
        mtk_rxwatch first{};
        mtk_rxwatch_init(&first,1,3,60000,true);
        mtk_rxwatch_step(&first,126888,143161,17240,107072,true);
        auto next=first;
        assert(mtk_rxwatch_step(&next,127950,143161,17246,107076,true)==MTK_RXW_IDLE);
        if (i==1) ++first.last_released;
        if (i==2) first.last_mcu=next.last_mcu;
        if (i==3) first.last_tx=next.last_tx-1;
        if (i==4) first.allow_reload=false;
        if (i==5) first.reloads=first.cap;
        if (i==6) first.have_action=true,first.last_action_ms=126000;
        MtkSaeHome::Pending p;
        p.arm(first,next,x,127950);
        x.serial++; x.received=128184; x.values[1]=765;
        uint64_t now=128190;
        if (i==7) ++x.serial;
        if (i==8) ++x.values[2];
        if (i==9) ++x.values[5];
        if (i==10) ++x.lease;
        if (i==11) ++x.token;
        if (i==12) ++x.hostRing;
        if (i==13) now+=126;
        if (i==14) x.stopped=true;
        if (i==15) next.watching=false;
        if (i==16) x.values[1]=306;
        if (i==17) ++next.since_ms;
        x.recordFifo(10,i==18 ? 2 : 1);
        assert(p.consume(next,x,now,143161)==(i==0));
        assert(!p.consume(next,x,now,143161));
        assert(next.watching==(i!=15) && !next.reloads);
    }
    // Actual observed 5 GHz return, FIFO counters, independent MCU and TX.
    uint8_t bssid[6]={0,1,2,3,4,5};
    MtkJoinParkGrant g{};
    g.epoch=160;
    g.request(549011,0,161,149,bssid,600000,2);
    g.lastRequest={161,161,149,0,1,155};
    uint8_t event[20]={0,0,20,0,0,161,0,149,0,2,1,155,0,0,1,0,0xc0,0x27,0x09,0};
    g.observe(549020,event,sizeof event);
    MtkLmacMib m{};
    m.lease=161;m.token=161;m.channel=149;m.epoch=0;m.attempt=5;
    memcpy(m.peer,bssid,6);
    auto capture = [&](uint32_t serial, uint64_t ms, uint64_t overflow) {
        m.serial=serial;m.received=ms;m.values[1]=overflow;
        m.values[2]=201279;m.values[5]=296;m.recordFifo(10,1);
    };
    MtkScanCache c{};
    MtkScanScope scope{10,1,149,1,true};
    auto ready = [&](uint32_t fw=0,uint32_t attempt=5,uint32_t last=0,uint64_t ms=552370) {
        return MtkSaeHome::confirmedFreeze(g,c,scope,m,fw,attempt,last,161,162,155,bssid,ms);
    };
    mtk_rxwatch w{};
    mtk_rxwatch_init(&w,1,3,60000,true);
    capture(144,549700,99);assert(!ready());
    assert(mtk_rxwatch_step(&w,550368,512717,44202,1093743,true)==MTK_RXW_IDLE);
    capture(145,550701,1180);assert(m.fifoRise==1081);
    assert(mtk_rxwatch_step(&w,551369,512717,44204,1093747,true)==MTK_RXW_IDLE);
    capture(146,551702,1808);assert(m.fifoRise==628);
    auto fifo=m;
    fifo.hostRing=w.last_released;
    auto early=[&](const mtk_rxwatch &state) {
        return MtkSaeHome::earlyVisit(state,fifo,552370,512717,44212,1093754);
    };
    assert(early(w));
    auto ctrl=w;
    ctrl.allow_reload=false;assert(!early(ctrl));
    ctrl=w;ctrl.have_sample=false;assert(!early(ctrl));
    ctrl=w;ctrl.reloads=ctrl.cap;assert(!early(ctrl));
    ctrl=w;ctrl.have_action=true;ctrl.last_action_ms=552000;assert(!early(ctrl));
    ctrl=w;ctrl.last_released=512716;assert(!early(ctrl));
    ctrl=w;ctrl.last_tx=1093753;assert(!early(ctrl));
    ctrl=w;ctrl.last_mcu=44212;assert(!early(ctrl));
    --fifo.hostRing;assert(!early(w));++fifo.hostRing;
    fifo.fifoReading.ms-=1000;assert(!early(w));fifo.fifoReading.ms+=1000;
    fifo.fifoRise=0;assert(!early(w));
    auto decision=w;
    assert(mtk_rxwatch_step(&decision,552370,512717,44212,1093754,true)==MTK_RXW_RELOAD);
    assert(ready() && w.reloads==0 && decision.reloads==1);
    assert(!ready(0,5,5) && !ready(1) && !ready(0,6));
    assert(!ready(0,5,0,551701) && !ready(0,5,0,553953));
    auto original=m;
    ++scope.link;assert(!ready());--scope.link;
    ++scope.domain;assert(!ready());--scope.domain;
    ++m.fifoReading.token;assert(!ready());m=original;
    g.tokenDeadline[162]=552371;assert(!ready());g.tokenDeadline[162]=0;
    g.rfBand=3;assert(!ready());g.rfBand=2;
    g.lastConfirmed.center=149;assert(!ready());g.lastConfirmed.center=155;
    ++m.fifoReading.bssid[1];assert(!ready());m=original;
    ++m.fifoReading.lease;assert(!ready());m=original;
    c.waiting=1;assert(!ready());c.waiting=0;
    c.partial.active=true;assert(!ready());c.partial.active=false;
    c.partial.ticket=543412;c.partial.scope=scope;assert(!ready());
    c.fiveReadTicket=543412;assert(ready());
    m.stopped=true;assert(!ready());m=original;
    capture(147,552700,1808);assert(!ready());
    m=original;m.values[2]++;m.received+=1000;m.serial++;m.values[1]++;
    m.recordFifo(10,1);assert(!ready());
    // Single visit: no credit taken for an observed scan without actual RX.
    m=original;assert(ready());
    MtkSaeHome::prepare(c,scope,161,552370);
    assert(c.partial.queued && c.partial.passive() && c.partial.ticket==552370);
    assert(c.fivePrivateTicket == c.partial.ticket);
    assert(!ready());
    c.partial.queued = false;
    assert(!ready());
    c.partial.result = -1;
    assert(!ready());
    c.partial.result = 1;
    c.partial.active = true; assert(!ready());
    c.partial.active = false;
    c.partial.returnGrantUntil=552900; assert(!ready());
    c.partial.returnGrantUntil=0;
    c.partial.returnAt=552490; assert(!ready());
    c.partial.returnAt=0; assert(ready());
    // Simulate Native replacing the completed private visit with a fresh
    // ticket. A success not yet polled by Native is never disposable.
    ++c.partial.ticket;assert(!ready());
    c.fiveReadTicket=c.partial.ticket;assert(ready());
    w.have_sample=w.watching=false;
    assert(mtk_rxwatch_step(&w,553400,512717,44214,1093755,true)==MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&w,554400,512717,44216,1093757,true)==MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&w,555400,512717,44220,1093760,true)==MTK_RXW_RELOAD);
    assert(w.reloads==1);
}
