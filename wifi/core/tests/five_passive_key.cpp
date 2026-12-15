// SPDX-License-Identifier: ISC
#include <cassert>
#include <initializer_list>
#include <cstring>
#include "MtkPartialSubset.hpp"
#include "MtkScanCache.hpp"
int main() {
    using M = MtkLegacyScanMode;
    using P = MtkPartialSubset;
    mtk_scan_channel_set s{};
    auto admit = [&](){return P::earlyFiveMode(&s,M::Passive,true,false);};
    assert(!admit() && !P::earlyFiveMode(nullptr,M::Passive,true,false));
    for(unsigned ch: {1u,6u,11u}) { assert(mtk_scan_add(&s,1,ch)); assert(admit()); }
    assert(!P::earlyFiveMode(&s,M::Passive,false,false));
    assert(!P::earlyFiveMode(&s,M::Passive,true,true));
    assert(!P::earlyFiveMode(&s,M::Restricted,true,false));
    uint8_t channels[4]={1,6,11,149};
    uint32_t flags[4]={0,0,0,0};
    MtkLegacyScanPlan plan;
    assert(plan.select(s,channels,flags,4,3,true,M::Passive,true));
    assert(plan.onlyTwo() && plan.count==3 && !memcmp(plan.primary,channels,3));
    MtkLegacyScanPlan bad;
    assert(!bad.select(s,channels,flags,2,2,true,M::Passive,true));
    assert(mtk_scan_add(&s,1,13) && !admit());
    assert(P::earlyFiveMode(&s,M::Active,false,false));
    s={}; assert(mtk_scan_add(&s,2,149) && !admit());
    assert(mtk_scan_add(&s,1,1) && !admit());
    MtkScanCache c{};
    auto &p=c.partial;
    p.waitingForFiveKeyTx=true;p.queuedBehindScanAt=253116;p.mode=M::Passive;
    assert(p.passive() && p.queuedHomeResult(true,false,253116)==0);
    assert(p.queuedHomeResult(true,true,253115)==-1);
    assert(p.queuedHomeResult(true,true,254315)==1);
    assert(p.queuedHomeResult(true,true,254316)==-1);
    assert(p.queuedHomeResult(false,true,253165)==-1);
}
