// Offline replay of the late MAIN freeze decision on 2F44186C.
// Compiles the production MtkHomeRenew.hpp + MtkRxRescan.hpp + MtkRxWatch.h directly.
// Raw values: idle-follow-20e2/deploy/idle3/track.jsonl n143-159, n323-335;
// The packet counters come from an earlier field build. Exact decision.now/since_ms,
// restoredAt, owner/sampling fields are NOT serialized; feasible intervals or
// explicitly reconstructed fields are marked below. No device/network/fault/throughput.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include "MtkRxWatch.h"
#include "MtkRxRescan.hpp"
#include "MtkHomeRenew.hpp"
using Owner = MtkRxRescan::Owner;
using EW = MtkRxRescan::EchoWatch;

// Raw mapping from source MtkNet.cpp:2803:
//   peerWatch: grant=owner.grant, sampledMs=previous.ms, cadenceMs=beaconCadenceAt,
//   burstMs=witnessedBurstAt, deliveryMs=lastDeliveryAt, eligible=previousEligible,
//   heavyBurstMs=heavyBurstAt, lastHeavyBurstMs=lastHeavyBurstAt, witness=previousWitness.
struct Fixture {
    Owner on{{3, 1, 97, 1, true}, 108, 0, 2, 108, 3}; // reconstructed: grant108/ch97/width2/join2; full scope/keyInstalls not serialized
    MtkRxRescan visit{};
    MtkHomeRenew h{};
    EW flow{};
    static constexpr uint64_t beacon = 1826689; // MtkRxHomeBeaconMs n333/n334
    static constexpr uint64_t burst = 1826805;  // n334 burstMs=heavyBurstMs=lastHeavyBurstMs=deliveryMs
    Fixture() {
        // Raw old visit: attempts1 phase3 firmware0 join2 grant100 token100 seq111
        // atMs224930 untilMs228220 rc0 proof2 trigger beacon-loss;
        // MtkRxRescanHome: seq111 ch97 grant99 start224932 done225127 coverage1/1 verified1 terminal1 cancelled0;
        // MtkRxRescanMainHome: attempts1 homeOnly1 mainWatchdog0 deferred0 proof2;
        // HomeReturn: seq111 returnGrant100 token100 coverage1 rc0.
        // returnMs=225127 from doneMs225127 (complete() sets returnMs=now); command not serialized (reconstructed 0).
        auto old = on; old.grant = old.token = 99;
        visit.begin(old, nullptr, 224930, 1000, 100, true, true);
        visit.seq = 111;
        ++old.grant; ++old.token;
        assert(visit.returnedTo(old));
        visit.complete(111, 225127, true, 2000, 110, true);
        visit.observe(225600, true, 3000, 120, 225400, 100);
        visit.observe(226600, true, 4000, 130, 226400, 100);
        visit.deferred = false;
        assert(!visit.fromMainWatchdog && visit.fromBeaconLoss && visit.homeOnly &&
               visit.homeTerminal && visit.proofWindows == 2 && !visit.command);
        assert(visit.owner.grant == 100 && visit.owner.sameAssociation(on));

        // Raw: issuedAt=1785450; first phase4 row n171 diag=1787823 => restoredAt<=1787823.
        // trigger repeated-beacon-loss; phase Restored/epoch108; releaseEpoch107 rc0;
        // geometry ch97/width2; three committed submissions [1755173,1780371,1785450]
        // within 120s (liveAvail0 raw at n334); exact restoredAt not published.
        h.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        h.phase = MtkHomeRenew::Restored;
        h.issuedAt = 1785450;
        h.restoredAt = 1787823; // conservative latest possible
        h.received = {108, 108, 97, 1, 2, 111};
        h.epoch = 108;
        h.sixOwner = on;
        h.releaseEpoch = 107;
        h.releaseRc = 0;
        for (uint64_t t : {1755173ULL, 1780371ULL, 1785450ULL}) h.noteLiveRelease(on, t);
        assert(!h.liveReleaseAvailable(on, 1828638));

        // Raw n334 MtkRxPeerWatch: grant108 sampledMs1828637 cadenceMs1826689
        // burstMs1826805 deliveryMs1826805 eligible0 heavyBurstMs1826805
        // lastHeavyBurstMs1826805 witness1. previous.beaconMs=1826689 (n333
        // MtkRxHomeBeaconMs); flow.sampled implied by sampled peer fields.
        flow.owner = on;
        flow.sampled = true;
        flow.previousWitness = true;
        flow.previous.ms = 1828637;
        flow.previous.beaconMs = 1826689;
        flow.beaconCadenceAt = 1826689;
        flow.heavyBurstAt = 1826805;
        flow.lastHeavyBurstAt = 1826805;
        flow.lastDeliveryAt = 1826805;
        flow.witnessedBurstAt = 1826805;
    }
    mtk_rxwatch decision(uint64_t now, uint64_t since, bool allow_reload=true, uint32_t reloads=1) const {
        mtk_rxwatch w{}; w.allow_reload=allow_reload; w.cap=3; w.reloads=reloads;
        w.have_action=true; w.last_action_ms=now; w.repeated_tx=true; w.mcu_moved=true;
        w.since_ms=since; w.watching=true; return w;
    }
    bool allow(uint64_t now, uint64_t since, const char **why=nullptr, bool allow_reload=true, uint32_t reloads=1) const {
        auto d=decision(now,since,allow_reload,reloads);
        return h.allowMainHome(on,now,visit,flow,beacon,d,why);
    }
};
static void expect(const char *label, const Fixture &g, uint64_t now, uint64_t since, const char *want, uint64_t bm=Fixture::beacon) {
    const char *why=nullptr; auto d=g.decision(now,since);
    bool ok=g.h.allowMainHome(g.on,now,g.visit,g.flow,bm,d,&why);
    if(ok || !why || strcmp(why,want)){ fprintf(stderr,"NEG FAIL %s: ok=%d why=%s want=%s\n",label,int(ok),why?why:"null",want); assert(0); }
}

int main(){
    Fixture base;
    // 1) Positive idle3 n334-shaped evidence over feasible unpublished inputs.
    //    Feasible intervals: now 1828638..1829389 (n334 first gate -> n335 reload/decision);
    //    since [burst, min(now-1, burst+2000)] and now-since<=2000;
    //    restoredAt in [1785450,1787823] (exact not published; first phase4 at1787823).
    //    The n334 gate reached window-issued, so decision/precondition obviously passed.
    const uint64_t nows[] = {1828638ULL, 1828672ULL, 1828805ULL, 1829000ULL, 1829200ULL, 1829389ULL};
    const uint64_t sinces[] = {1828637ULL, 1828672ULL, 1828805ULL};
    const uint64_t restoreds[] = {1785567ULL, 1787000ULL, 1787823ULL};
    unsigned positives=0;
    for(uint64_t r: restoreds){
        Fixture g=base; g.h.restoredAt=r;
        for(uint64_t now: nows) for(uint64_t since: sinces){
            if(since>=now || since<Fixture::burst || since-Fixture::burst>EW::heavyBurstAgeMs || now-since>EW::heavyBurstAgeMs) continue;
            const char *why=nullptr;
            bool ok=g.allow(now,since,&why);
            if(!ok){ fprintf(stderr,"POSITIVE FAIL now=%llu since=%llu restored=%llu why=%s\n",(unsigned long long)now,(unsigned long long)since,(unsigned long long)r,why?why:"null"); assert(0); }
            ++positives;
        }
    }
    assert(positives == 39);
    printf("POSITIVE current 2F44186C: %u feasible (now,since,restoredAt) combinations pass; issuedEnd=1815450, restoredEnd<=1817823, burst=1826805, beacon-burst=116ms\n",positives);

    // 2) Production watchdog replay on raw-ordered distinct ~1s snapshots.
    // Early n143=1781304, n147=1782307, n151=1783310, n155=1784564, n159=1785566:
    // MAIN moves at 1782307, 1784564, 1785566; same-main sample 1783310 is a single
    // sample before next MAIN move, so no two active same-MAIN samples => no RELOAD.
    {
        mtk_rxwatch w{}; mtk_rxwatch_init(&w,1,3,60000,true);
        const uint64_t ms[]={1781304,1782307,1783310,1784564,1785566};
        const uint64_t mainv[]={17443057,17456015,17456015,17456018,17456019};
        const uint32_t mcu[]={130738,130858,130860,130863,130865};
        const uint32_t tx[]={1881546,1882184,1882186,1882189,1882191};
        for(int i=0;i<5;i++) assert(mtk_rxwatch_step(&w,ms[i],mainv[i],mcu[i],tx[i],true)==MTK_RXW_IDLE);
        assert(w.reloads==0 && w.would==0);
        printf("WATCHDOG early n144-159: raw distinct ~1s snapshots (MAIN advances) => IDLE, reloads=0, no MAIN reload decision; TCP stall ended by renewal at n159\n");
    }
    // Final feasible watchdog schedule (sample times NOT serialized):
    // t0=1827671 MAIN moves; t1=1828672 MAIN frozen+TX/MCU moved; t2=1829389 RELOAD
    // (t2 aligns n335 decision atMs; n334 first gate; n335 is post-reload, not pre-reload state).
    {
        mtk_rxwatch w{}; mtk_rxwatch_init(&w,1,3,60000,true);
        assert(mtk_rxwatch_step(&w,1827671,19699151,142532,1997234,true)==MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w,1828672,19699151,142533,1997235,true)==MTK_RXW_IDLE);
        assert(w.watching && w.since_ms==1828672);
        assert(mtk_rxwatch_step(&w,1829389,19699151,142534,1997236,true)==MTK_RXW_RELOAD);
        assert(w.reloads==1 && w.last_action_ms==1829389 && w.since_ms==1828672 && w.repeated_tx && w.mcu_moved && w.allow_reload && w.have_action);
        printf("WATCHDOG final feasible schedule: t0=1827671 IDLE, t1=1828672 watching since=1828672, t2=1829389 RELOAD reloads=1 (exact t1/t2 unpublished; consistent with n334/n335)\n");
        const char *why=nullptr;
        assert(base.h.allowMainHome(base.on,1829389,base.visit,base.flow,Fixture::beacon,w,&why));
        printf("POSITIVE decision+witness: now=1829389 since=1828672 restoredAt=1787823 -> current allow=1 (since-burst=1867ms, now-since=717ms, beacon-burst=116ms)\n");
    }

    // 3) Trigger-required preconditions / normal-renewal distinction / fail-closed.
    assert(MtkHomeRenew::mainHomeTrigger(MtkHomeRenew::RepeatedBeaconLoss));
    for (auto d : {MtkHomeRenew::Main, MtkHomeRenew::Peer, MtkHomeRenew::AfterScan, MtkHomeRenew::AfterRenewal,
                   MtkHomeRenew::ExpiredBulk, MtkHomeRenew::LostOnReturn, MtkHomeRenew::BeaconLoss,
                   MtkHomeRenew::LeaseExpiry, MtkHomeRenew::IdleLeaseExpiry}) {
        assert(!MtkHomeRenew::mainHomeTrigger(d));
        Fixture g=base; g.h.trigger=d;
        expect("normal-renewal-trigger", g, 1829000, 1828672, "trigger");
    }
    { // No MAIN reload decision => deny before any policy (early stall and normal controls have no decision/gate/reload).
        const char *why=nullptr;
        assert(!base.allow(1829000,1828672,&why,false,1) && !strcmp(why,"decision"));
        assert(!base.allow(1829000,1828672,&why,true,0) && !strcmp(why,"decision"));
    }
    // 4) Negatives: raw-derived n334-shaped fixture; every mutation is labelled counterfactual.
    const uint64_t N=1829000, S=1828672;
    expect("tail-delivery", [&]{auto g=base; g.flow.lastDeliveryAt=g.burst+1; return g;}(), N,S,"late-burst");
    expect("witnessed-mismatch", [&]{auto g=base; g.flow.witnessedBurstAt=g.burst+1; return g;}(), N,S,"late-burst");
    expect("lastHeavy-mismatch", [&]{auto g=base; g.flow.lastHeavyBurstAt=g.burst+1; return g;}(), N,S,"late-burst");
    expect("old-latch-only", [&]{auto g=base; g.flow.heavyBurstAt=0; return g;}(), N,S,"late-burst");
    expect("burst-within-restored-window", [&]{auto g=base; g.h.restoredAt=1797000; return g;}(), 1829389,1828672,"late-burst");
    expect("cadence-unarmed", [&]{auto g=base; g.flow.beaconCadenceAt=0; return g;}(), N,S,"late-beacon");
    expect("beacon-far-from-burst", [&]{auto g=base; g.flow.beaconCadenceAt=g.flow.previous.beaconMs=1826300; return g;}(), N,S,"late-beacon",1826300);
    expect("beacon-mismatch", [&]{auto g=base; g.flow.previous.beaconMs=1826688; return g;}(), N,S,"flow-beacon");
    expect("since-burst-gt-2000", base, 1829389,1828806,"late-since");
    expect("now-since-gt-2000", base, 1829389,1827300,"late-since");
    expect("previous-stale-2501", [&]{auto g=base; g.flow.previous.ms=1829389-2501; return g;}(), 1829389,1828672,"flow-fresh");
    expect("previous-preburst", [&]{auto g=base; g.flow.previous.ms=g.burst-1; return g;}(), 1828638,1828637,"late-fresh");
    expect("keyInstalls-mismatch", [&]{auto g=base; g.h.sixOwner.keyInstalls=4; return g;}(), N,S,"grant-identity");
    expect("token-mismatch", [&]{auto g=base; g.h.received.token=107; return g;}(), N,S,"grant-identity");
    expect("visit-from-main-watchdog", [&]{auto g=base; g.visit.fromMainWatchdog=true; return g;}(), N,S,"visit-evidence");
    expect("visit-proof-1", [&]{auto g=base; g.visit.proofWindows=1; return g;}(), N,S,"visit-evidence");
    expect("visit-same-grant", [&]{auto g=base; g.visit.owner.grant=g.on.grant; return g;}(), N,S,"visit-owner");
    expect("visit-deferred", [&]{auto g=base; g.visit.deferred=true; return g;}(), N,S,"visit-state");
    expect("budget-available", [&]{auto g=base; for(auto &t:g.h.liveReleaseTimes) t=0; return g;}(), N,S,"release-budget");
    expect("release-rc-1", [&]{auto g=base; g.h.releaseRc=1; return g;}(), N,S,"release-rc");
    expect("release-epoch-same", [&]{auto g=base; g.h.releaseEpoch=108; return g;}(), N,S,"release-epoch");
    expect("phase-WaitData", [&]{auto g=base; g.h.phase=MtkHomeRenew::WaitData; return g;}(), N,S,"phase");
    expect("no-witness", [&]{auto g=base; g.flow.previousWitness=false; return g;}(), N,S,"flow-witness");
    expect("flow-owner-mismatch", [&]{auto g=base; g.flow.owner.keyInstalls=4; return g;}(), N,S,"flow-owner");
    { const char *why=nullptr; assert(!base.allow(N,S,&why,false,1) && why && !strcmp(why,"decision")); assert(!base.allow(N,S,&why,true,0) && why && !strcmp(why,"decision")); }
    // Window boundary / early path preservation.
    expect("issued-window-only", [&]{auto g=base; g.h.issuedAt=N-30000; g.h.restoredAt=N-1000; return g;}(), N,S,"window-issued");
    expect("restored-window-only", [&]{auto g=base; g.h.issuedAt=N-1000; g.h.restoredAt=N-30000; return g;}(), N,S,"window-restored");
    expect("both-past-but-no-late-burst", [&]{auto g=base; g.h.issuedAt=N-30001; g.h.restoredAt=N-30001; return g;}(), N,S,"late-burst");
    printf("NEGATIVES current: tail/witness/latch, restored-window, cadence/proximity, since, previous freshness, decision/grant/visit/budget/release/trigger/phase/owner, early window boundaries all rejected with expected reasons\n");

    // 5) Post-trigger suppression: one-shot visit consumed; watchdog cooldown/cap.
    {
        mtk_rxwatch w=base.decision(1829389,1828672); w.freeze_ms=1; w.max_gap_ms=2500; w.cooldown_ms=60000;
        assert(base.allow(1829389,1828672));
        MtkRxRescan consumed=base.visit;
        consumed.beginMainHome(base.on,w,1829389,9000,1000);
        auto d2=base.decision(1829390,1828672,true,2); // a hypothetical second MAIN decision must not reuse the old visit
        const char *why=nullptr;
        bool second=base.h.allowMainHome(base.on,1829390,consumed,base.flow,Fixture::beacon,d2,&why);
        assert(!second && why && (!strcmp(why,"visit-state") || !strcmp(why,"visit-evidence")));
        printf("SUPPRESSION one-shot: beginMainHome consumes old visit -> second main-home denied (%s)\n",why);

        mtk_rxwatch w2=w;
        uint32_t s1=mtk_rxwatch_step(&w2,1829389+1000,19699151,142535,1997237,true);
        uint32_t s2=mtk_rxwatch_step(&w2,1829389+2000,19699151,142536,1997238,true);
        uint32_t s3=mtk_rxwatch_step(&w2,1829389+3000,19699151,142537,1997239,true);
        assert(s1==MTK_RXW_IDLE && s2==MTK_RXW_IDLE && s3==MTK_RXW_FROZEN);
        printf("SUPPRESSION watchdog cooldown: post-RELOAD +1s IDLE, +2s watching, +3s FROZEN (cooldown representative 60s; cooldown not serialized in raw)\n");

        mtk_rxwatch w3{}; mtk_rxwatch_init(&w3,1,3,60000,true); w3.reloads=3; w3.have_action=false; w3.have_sample=false; w3.watching=false;
        (void)mtk_rxwatch_step(&w3,1829389+1000,19699151,142535,1997237,true);
        assert(mtk_rxwatch_step(&w3,1829389+2000,19699151,142536,1997238,true)==MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w3,1829389+3000,19699151,142537,1997239,true)==MTK_RXW_CAPPED);
        printf("SUPPRESSION watchdog cap: reloads=cap(3) -> CAPPED, no further RELOAD\n");
    }
    printf("REPLAY PASS (current 2F44186C): idle3 n334 lateMain positive on feasible raw-derived inputs; early stall/normal renewals fail closed; one-shot/cooldown/cap suppression verified\n");
    return 0;
}
