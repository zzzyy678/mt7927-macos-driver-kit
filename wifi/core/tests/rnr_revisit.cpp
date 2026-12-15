// SPDX-License-Identifier: ISC
#include <cassert>
#include <initializer_list>
#include <cstring>
#include "MtkRnrRevisit.hpp"
struct Row {
    uint32_t seenGen=5;
    unsigned rfBand=1, ch=6;
    bool rnrIntact=false, rnrSourceLost=false, hasScanRnr=false;
};
int main(){
    using M=MtkLegacyScanMode;
    MtkScanCache c{};
    auto &p=c.partial;
    p.active=true;p.requireCoverage=true;
    p.scope={5,1,149,1,true};p.retainedGrant=101;
    p.generation=5;p.returnAt=322600;p.ticket=321181;p.result=0;
    c.lastChannels=c.lastVisited=11;
    for (unsigned i=1;i<=11;i++)mtk_scan_add(&p.set,1,i);
    Row b[5]{}; MtkRnrRevisit r{};
    auto plan=[&](unsigned n=1){return r.plan(c,b,n,5,5,322803);};
    for (auto k:{&p.queued,&p.cancelTried,&p.queuedSubset,&p.recoveryProbe,&p.idlePassive,&p.yieldedHome,&c.looking,&c.rxRecovery}) {
        *k=true; assert(!plan());*k=false;
    }
    for (auto k:{&c.attached,&c.waiting,&c.cached,&c.forced}){
        *k=1;assert(!plan());*k=0;
    }
    b[0].rnrIntact=true;assert(!plan());b[0].rnrIntact=false;
    b[0].rnrSourceLost=true;assert(!plan());b[0].rnrSourceLost=false;
    b[0].hasScanRnr=true;assert(!plan());b[0].hasScanRnr=false;
    b[0].seenGen=4;assert(!plan());b[0].seenGen=5;
    b[0].rfBand=2;assert(!plan());b[0].rfBand=1;
    b[0].ch=12;assert(!plan());b[0].ch=6;
    assert(!plan(5) && !plan(0));
    c.lastVisited=10;assert(!plan());c.lastVisited=11;
    b[1].ch=2;b[2].ch=3;b[3].ch=4;assert(!plan(4));
    assert(plan(3));assert(r.channels==3);
    assert(r.owns(p) && !plan(3));
    assert(mtk_scan_has(&r.missing,1,2) && mtk_scan_has(&r.missing,1,3) && mtk_scan_has(&r.missing,1,6));
    p.mode=M::Passive;p.active=false;p.queued=true;p.returnAt=0;
    assert(r.ready(c,5,322807) && !r.ready(c,5,322802) && !r.ready(c,5,323103));
    assert(!r.ready(c,6,322809));
    ++p.retainedGrant;assert(!r.ready(c,5,322809));--p.retainedGrant;
    ++p.ticket;assert(!r.ready(c,5,322809));--p.ticket;
    p.mode=M::Active;assert(!r.ready(c,5,322810));p.mode=M::Passive;
    c.busyAt=322807;assert(!r.ready(c,5,322812));c.busyAt=0;
    uint8_t channels[12]={1,2,3,4,5,6,7,8,9,10,11,149};
    uint32_t flags[12]={};
    MtkLegacyScanPlan pass;
    assert(pass.select(r.missing,channels,flags,12,11,true,p.mode,true));
    assert(pass.count==3 && pass.onlyTwo() && pass.primary[0]==2 && pass.primary[1]==3 && pass.primary[2]==6);
    assert(!p.completed(true,2,3) && !p.completed(false,3,3) && p.completed(true,3,3));
    assert(mtk_scan_has(&p.set,1,11));
}
