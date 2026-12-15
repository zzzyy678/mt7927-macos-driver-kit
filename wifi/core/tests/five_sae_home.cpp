// SPDX-License-Identifier: ISC
#include <cassert>
#include <initializer_list>
#include <cstring>
#include "MtkSaeHome.hpp"
#include "MtkIpHome.hpp"

int main() {
    using D=MtkSaeHome::Decision;
    uint8_t bssid[6]={0,1,2,3,4,5};
    MtkJoinParkGrant g{};
    g.epoch=307;
    g.request(1000,0,52,149,bssid,600000,2);
    g.lastRequest={308,52,149,0,0,149};
    uint8_t ack[20]={0,0,20,0,0,52,0,149,0,2,0,149,0,0,1,0,0xc0,0x27,0x09,0};
    g.observe(1009,ack,sizeof ack);
    const auto orig=g;
    MtkScanCache c{};
    MtkScanScope scope{11,8,149,1,true};
    auto plan=[&](uint64_t now=3000,uint64_t beacon=2900,bool idle=true,bool retained=true){
        return MtkSaeHome::plan(g,c,scope,308,52,53,bssid,now,beacon,idle,retained);
    };
    assert(g.granted && plan()==D::Visit);
    assert(plan(3000,2900,false)==D::Wait && plan(3000,2900,true,false)==D::Wait);
    for (auto t:{0u,1009u,2000u,3001u}) assert(plan(3000,t)==D::Wait);
    assert(plan(3000,2001)==D::Visit && plan(31008,31007)==D::Visit);
    assert(plan(31009,31008)==D::Skip && plan(998,997)==D::Skip);
    g.tokenDeadline[53]=3001; assert(plan()==D::Wait);g=orig;
    g.deadline=12999;assert(plan()==D::Skip);g=orig;
    g.granted=false;assert(plan()==D::Skip);g=orig;
    ++g.epoch;assert(plan()==D::Skip);g=orig;
    g.peer[2]^=1;assert(plan()==D::Skip);g=orig;
    g.lastConfirmed.width=1;g.lastConfirmed.center=155;assert(plan()==D::Skip);g=orig;
    g.lastConfirmed.token=51;assert(plan()==D::Skip);g=orig;
    g.lastRequest.epoch=307;assert(plan()==D::Skip);g=orig;
    g.lastRequest.sco=1;assert(plan()==D::Skip);g=orig;
    g.rfBand=3;assert(plan()==D::Skip);g.rfBand=1;assert(plan()==D::Skip);g=orig;
    scope.channel=1;assert(plan()==D::Skip);scope.channel=149;
    scope.dbdc=false;assert(plan()==D::Skip);scope.dbdc=true;
    c.busyAt=1000;assert(plan()==D::Wait);c={};
    for (auto p:{&c.looking,&c.rxRecovery,&c.partial.active,&c.partial.queued,&c.partial.recoveryProbe}) {
        *p=true;assert(plan()==D::Wait);*p=false;
    }
    for (auto p:{&c.waiting,&c.cached,&c.attached,&c.forced,&c.activeForce}) {
        *p=1;assert(plan()==D::Wait);*p=0;
    }
    c.partial.returnGrantUntil=3100;assert(plan()==D::Wait);c={};
    c.partial.returnAt=2950;assert(plan()==D::Wait);c={};
    c.partial.ticket=2900;c.partial.scope=scope;assert(plan()==D::Wait);
    c.fiveReadTicket=2900; assert(plan()==D::Visit);
    c.forced=c.forceAssigned=c.activeForce=3;assert(plan()==D::Visit);
    c.looking=true;assert(plan()==D::Wait);c.looking=false;
    c.attached=1;assert(plan()==D::Wait);c.attached=0;
    c.fiveReadTicket=2899;assert(plan()==D::Wait);
    --c.partial.scope.link;c.subsetRejectTicket=3020;assert(plan()==D::Visit);
    MtkSaeHome::prepare(c,scope,308,3000);
    const auto &p=c.partial;
    assert(p.ticket==3021 && p.scope==scope && p.retainedGrant==308 && p.queued && !p.active);
    assert(p.requireCoverage && p.passive() && !p.recoveryProbe && !p.queuedSubset && !p.sixGroup);
    assert(!p.result && !c.waiting && !c.native && c.subsetRejectTicket==3020);
    assert(!p.completed(true,0,1) && !p.completed(false,1,1) && p.completed(true,1,1));
    assert(plan()==D::Wait);
    MtkLegacyScanPlan lp;
    uint8_t ch[]={1,6,11,36,149,153};
    uint32_t fl[]={0,0,0,0,CHAN_NO_IR,0};
    assert(lp.select(p.set,ch,fl,6,3,true,p.mode,true));
    assert(lp.count==1 && lp.two==0 && lp.primary[0]==149);
    assert(!lp.select(p.set,ch,fl,4,3,true,p.mode,true));
    assert(!std::strcmp(mtkIpHomeStageName(MtkIpHomeStage::SaeVisit),"sae-primary-visit"));
}
