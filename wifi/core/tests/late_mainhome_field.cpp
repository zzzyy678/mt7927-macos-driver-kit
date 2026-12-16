// Field replay for the A9B77716 late MAIN freeze (grant 98, D58FB252).
// Offline host test: real headers/state machines; MAIN/TX/MCU sample series
// comes from the recorded 1235153..1248187 rows. The record ends at 1248187
// with reloads 0/3; T2=1249187 is an explicitly simulated next 1000-tick step
// (actual reload time was not recorded). No MAIN counting or reload condition
// is changed here: the main-home opportunity is only consumed after the real
// watchdog already returned RELOAD.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include "MtkRxWatch.h"
#include "MtkRxRescan.hpp"
#include "MtkHomeRenew.hpp"

using Owner = MtkRxRescan::Owner;
using EW = MtkRxRescan::EchoWatch;
using S = MtkRxRescan::EchoWatch::Sample;

static S sample(uint64_t ms, uint64_t peer, uint64_t wide, uint64_t mcu, uint32_t delivered,
                uint32_t requests, uint32_t acked, uint64_t beacon, uint64_t scanStart = 1206373,
                uint16_t tu = 103, uint32_t survey = 2) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = delivered;
    s.requests = requests; s.acked = acked; s.scanStart = scanStart; s.beaconMs = beacon;
    s.beaconTu = tu; s.survey = survey;
    return s;
}

// Build the published grant-98 EchoWatch state through real observe():
// heavyBurstAt 1234259 -> tail delivery 1234474; 7 s witness expiry clears
// heavyBurstAt but keeps lastHeavyBurstAt; last sample 1248058.
static EW fieldFlow(const Owner &current) {
    EW f{};
    (void)f.observe(current, sample(1234000, 1000, 100, 29403, 1000, 10, 10, 1233982), false, false, true, false, false);
    (void)f.observe(current, sample(1234259, 1600, 200, 29538, 1600, 11, 20, 1234200), false, false, true, false, false);
    assert(f.heavyBurstAt == 1234259 && f.lastHeavyBurstAt == 1234259);
    (void)f.observe(current, sample(1234474, 1750, 300, 29560, 1800, 12, 30, 1234291), false, false, true, false, false);
    assert(f.lastDeliveryAt == 1234474 && f.heavyBurstAt == 1234259 && f.lastHeavyBurstAt == 1234259);
    assert(f.witnessedBurstAt == 1234474);
    for (uint64_t t : {1235500ULL, 1236500ULL, 1237500ULL, 1238500ULL, 1239500ULL, 1240600ULL,
                       1241600ULL, 1243000ULL, 1244500ULL, 1246000ULL, 1247500ULL, 1248058ULL}) {
        (void)f.observe(current, sample(t, 1750, 300, 29560 + (t - 1234474) / 1000, 1800, 12, 30, 1234291),
                        false, false, true, false, false);
    }
    assert(f.sampled && f.previousWitness && f.owner == current);
    assert(f.beaconCadenceAt == 1234291 && f.heavyBurstAt == 0 && f.lastHeavyBurstAt == 1234259);
    assert(f.lastDeliveryAt == 1234474 && f.previous.ms == 1248058);
    return f;
}

struct Fixture {
    MtkScanScope scope{3, 1, 97, 1, true};
    Owner current{scope, 98, 0, 2, 98, 6};
    MtkRxRescan visit{};
    MtkHomeRenew h{};
    EW flow{};
    mtk_rxwatch w{};
    uint64_t issued = 1232423, restored = 1233148, beacon = 1234291;
    uint64_t T0 = 1247185, T1 = 1248187, T2 = 1249187; // T2 simulated next step
    uint64_t heavy = 1234259, delivery = 1234474;

    Fixture() : flow(fieldFlow(current)) {
        Owner start{scope, 95, 0, 2, 95, 6};
        visit.begin(start, nullptr, 1206371, 1000000, 100, true, true);
        visit.seq = 124;
        Owner ret{scope, 96, 0, 2, 96, 6};
        assert(visit.returnedTo(ret));
        visit.complete(124, 1206660, true, 1001000, 200, true);
        visit.observe(1206700, true, 1002000, 300, 1206690, 103);
        visit.observe(1206800, true, 1003000, 400, 1206790, 103);
        visit.deferred = false;

        h.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        h.phase = MtkHomeRenew::Restored;
        h.issuedAt = issued;
        h.restoredAt = restored;
        h.received = {98, 98, 97, 1, 2, 111};
        h.epoch = 98;
        h.sixOwner = current;
        h.releaseEpoch = 97;
        h.releaseRc = 0;
        h.acquireRc = 0;
        for (uint64_t t : {1201833ULL, 1215408ULL, 1232423ULL}) h.noteLiveRelease(current, t);
        assert(!h.liveReleaseAvailable(current, T2));

        mtk_rxwatch_init(&w, 1, 3, 60000, true);
        assert(mtk_rxwatch_step(&w, T0, 2389013, 29700, 128284, true) == MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w, T1, 2389013, 29701, 128285, true) == MTK_RXW_IDLE);
        assert(w.reloads == 0 && w.watching && w.since_ms == T1);
        assert(mtk_rxwatch_step(&w, T2, 2389013, 29702, 128286, true) == MTK_RXW_RELOAD);
        assert(w.reloads == 1 && w.last_action_ms == T2 && w.since_ms == T1);
        assert(w.repeated_tx && w.mcu_moved && w.have_action && w.allow_reload);
    }

    // Every pointer actually overrides its state; no ignored hh argument.
    bool allow(const MtkHomeRenew *hh = nullptr, const EW *ff = nullptr,
               const MtkRxRescan *vv = nullptr, uint64_t now = 0, uint64_t bm = 1234291,
               const mtk_rxwatch *ww = nullptr, const char **why = nullptr) const {
        const auto &H = hh ? *hh : h;
        const auto &F = ff ? *ff : flow;
        const auto &V = vv ? *vv : visit;
        const auto &W = ww ? *ww : w;
        return H.allowMainHome(current, now ? now : T2, V, F, bm, W, why);
    }
};

// Real watchdog samples from the record at 1235153..1248187 (MAIN/TX/MCU as
// published), then one explicitly simulated next 1000-tick step.
static void fieldMainSeries() {
    struct Step { uint64_t ms, main, mcu, tx; };
    const Step rows[] = {
        {1235153, 2388981, 29659, 128242}, {1236406, 2388995, 29660, 128243},
        {1237409, 2388999, 29665, 128248}, {1238412, 2389001, 29670, 128253},
        {1239666, 2389003, 29674, 128256}, {1240668, 2389003, 29676, 128258},
        {1241669, 2389004, 29678, 128260}, {1242672, 2389004, 29687, 128269},
        {1243925, 2389009, 29694, 128278}, {1244929, 2389009, 29696, 128280},
        {1245932, 2389012, 29698, 128282}, {1247185, 2389013, 29700, 128284},
        {1248187, 2389013, 29701, 128285},
    };
    mtk_rxwatch w{};
    mtk_rxwatch_init(&w, 1, 3, 60000, true);
    for (const auto &r : rows)
        assert(mtk_rxwatch_step(&w, r.ms, r.main, r.mcu, r.tx, true) != MTK_RXW_RELOAD);
    // Record cutoff: real diagnostics were still reloads 0/3 at 1248187.
    assert(w.reloads == 0 && w.watching && w.since_ms == 1248187 && !w.have_action);
    // Simulated continuation only: next 1000-tick sample has MAIN unchanged.
    assert(mtk_rxwatch_step(&w, 1249187, 2389013, 29702, 128286, true) == MTK_RXW_RELOAD);
    assert(w.reloads == 1 && w.since_ms == 1248187 && w.last_action_ms == 1249187);
}

static void expectDeny(const char *label, Fixture &f, const char *want, bool useH = false,
                       bool useV = false, bool useW = false) {
    const char *why = nullptr;
    bool ok;
    const MtkHomeRenew *hh = useH ? (const MtkHomeRenew *)&f.h : nullptr;
    const MtkRxRescan *vv = useV ? &f.visit : nullptr;
    const mtk_rxwatch *ww = useW ? &f.w : nullptr;
    ok = f.allow(hh, nullptr, vv, 0, 1234291, ww, &why);
    if (ok || !why || std::strcmp(why, want)) {
        fprintf(stderr, "DENY FAIL %s: ok=%d why=%s want=%s\n", label, int(ok), why ? why : "(null)", want);
        assert(0);
    }
}

int main() {
    fieldMainSeries();
    printf("field MAIN series 1235153..1248187: reloads 0/3 at cutoff; T2=1249187 simulated -> RELOAD\n");

    Fixture base;
    const char *why = nullptr;
    assert(base.allow(nullptr, nullptr, nullptr, 0, 1234291, nullptr, &why));
    assert(why == nullptr);
    printf("late field positive: T2-issued=%llu T2-restored=%llu T2-prev=%llu heavyLatch=%llu allow=1\n",
           (unsigned long long)(base.T2 - base.issued), (unsigned long long)(base.T2 - base.restored),
           (unsigned long long)(base.T2 - base.flow.previous.ms),
           (unsigned long long)base.flow.lastHeavyBurstAt);
    assert(base.flow.heavyBurstAt == 0 && base.flow.lastHeavyBurstAt == 1234259);

    // Positive 781d must also pass with the new windows/latch.
    {
        Fixture f;
        f.current = {f.scope, 88, 0, 2, 88, 6};
        f.visit = {};
        Owner s82{f.scope, 82, 0, 2, 82, 6};
        f.visit.begin(s82, nullptr, 1438000, 2051591, 100, true, true);
        f.visit.seq = 104;
        Owner r83{f.scope, 83, 0, 2, 83, 6};
        assert(f.visit.returnedTo(r83));
        f.visit.complete(104, 1438291, true, 2060000, 110, true);
        f.visit.observe(1439214, true, 2122856, 120, 1439073, 103);
        f.visit.observe(1440216, true, 2192852, 130, 1440200, 103);
        f.visit.deferred = false;
        f.h = {};
        f.h.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        f.h.phase = MtkHomeRenew::Restored;
        f.h.issuedAt = 1615793;
        f.h.restoredAt = 1616557;
        f.h.received = {88, 88, 97, 1, 2, 111};
        f.h.epoch = 88;
        f.h.sixOwner = f.current;
        f.h.releaseEpoch = 87;
        for (uint64_t t : {1447813ULL, 1478539ULL, 1575022ULL, 1585282ULL, 1615793ULL})
            f.h.noteLiveRelease(f.current, t);
        f.flow = {};
        f.flow.owner = f.current;
        f.flow.sampled = true;
        f.flow.previousWitness = true;
        f.flow.previous.ms = 1618739;
        f.flow.previous.beaconMs = 1616535;
        f.flow.beaconCadenceAt = 1616535;
        f.flow.heavyBurstAt = 0;
        f.flow.lastHeavyBurstAt = 1616557;
        f.flow.lastDeliveryAt = 1616776;
        mtk_rxwatch w{};
        mtk_rxwatch_init(&w, 1, 3, 60000, true);
        assert(mtk_rxwatch_step(&w, 1616776, 10909132, 66407, 504322, true) == MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w, 1617779, 10909132, 66408, 504323, true) == MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w, 1618989, 10909132, 66409, 504324, true) == MTK_RXW_RELOAD);
        f.w = w;
        const char *w2 = nullptr;
        assert(f.allow(nullptr, nullptr, nullptr, 1618989, 1616535, nullptr, &w2));
        printf("781d positive: T2-issued=%llu T2-prev=%llu latch=%llu allow=1\n",
               (unsigned long long)(1618989 - 1615793), (unsigned long long)(1618989 - 1618739),
               (unsigned long long)f.flow.lastHeavyBurstAt);
    }

    // Positive must fail when the passed hh/ww override is bad: catches ignored args.
    {
        Fixture f;
        MtkHomeRenew h2 = f.h; h2.phase = MtkHomeRenew::WaitData;
        const char *w2 = nullptr;
        assert(!f.allow(&h2, nullptr, nullptr, 0, 1234291, nullptr, &w2));
        assert(w2 && !std::strcmp(w2, "phase"));
        mtk_rxwatch bad = f.w; bad.reloads = 0;
        assert(!f.allow(nullptr, nullptr, nullptr, 0, 1234291, &bad, &w2));
        assert(w2 && !std::strcmp(w2, "decision"));
        MtkRxRescan badv = f.visit; badv.fromMainWatchdog = true;
        assert(!f.allow(nullptr, nullptr, &badv, 0, 1234291, nullptr, &w2));
        assert(w2 && !std::strcmp(w2, "visit-evidence"));
    }

    // Isolated negative cases: every case is a fresh Fixture, one mutation,
    // expected concise deny reason; no state leaks from the previous case.
    {
        Fixture f;
        f.h.issuedAt = f.T2 - 30000; expectDeny("issued-window", f, "window-issued", true);
        f = Fixture(); f.h.issuedAt = f.T2 - 30000 + 1; f.h.restoredAt = f.h.issuedAt; assert(f.allow());
        f = Fixture(); f.h.restoredAt = f.T2 - 30000; expectDeny("restored-window", f, "window-restored", true);
        f = Fixture(); f.h.releaseRc = 1; expectDeny("release-rc", f, "release-rc", true);
        f = Fixture(); f.h.releaseEpoch = 96; expectDeny("release-epoch", f, "release-epoch", true);
        f = Fixture(); f.h.received.width = 1; expectDeny("geometry", f, "geometry", true);
        f = Fixture(); for (auto &t : f.h.liveReleaseTimes) t = 0; expectDeny("release-budget", f, "release-budget", true);
        f = Fixture(); f.h.phase = MtkHomeRenew::WaitData; expectDeny("state", f, "phase", true);
        // late5: mainHome Demand is NOT expanded beyond late2's RepeatedBeaconLoss
        // one-shot final visit. All other demands (including late4's AfterScan/
        // LeaseExpiry/AfterRenewal) are rejected at the trigger gate.
        for (auto trig : {MtkHomeRenew::AfterScan, MtkHomeRenew::LeaseExpiry, MtkHomeRenew::AfterRenewal,
                          MtkHomeRenew::BeaconLoss, MtkHomeRenew::Peer}) {
            f = Fixture(); f.h.trigger = trig; expectDeny("trigger-rejected", f, "trigger", true);
        }
        // When live release budget is still available, RepeatedBeaconLoss main-home
        // is still denied (budget rule unchanged).
        f = Fixture(); f.h.trigger = MtkHomeRenew::RepeatedBeaconLoss;
        f.h.liveReleaseTimes[f.h.nextLiveRelease] = 0;
        expectDeny("release-budget", f, "release-budget", true);
        f = Fixture(); f.h.sixOwner.keyInstalls = 5; expectDeny("grant-identity", f, "grant-identity", true);
        f = Fixture(); f.visit.deferred = true; expectDeny("visit-state", f, "visit-state", true, true);
        f = Fixture(); f.visit.fromMainWatchdog = true; expectDeny("visit-evidence", f, "visit-evidence", true, true);
        f = Fixture(); f.visit.owner.keyInstalls = 5; expectDeny("visit-owner", f, "visit-owner", true, true);
        f = Fixture(); f.visit.owner.grant = 98; expectDeny("visit-grant", f, "visit-owner", true, true);
        f = Fixture(); f.visit.returnMs = f.issued; expectDeny("visit-return", f, "visit-evidence", true, true);
        f = Fixture(); f.flow.sampled = false; expectDeny("flow-sampled", f, "flow-sampled");
        f = Fixture(); f.flow.previousWitness = false; expectDeny("flow-witness", f, "flow-witness");
        f = Fixture(); f.flow.owner.keyInstalls = 5; expectDeny("flow-owner", f, "flow-owner");
        f = Fixture(); f.flow.lastDeliveryAt = f.issued; expectDeny("delivery-old", f, "flow-burst");
        f = Fixture(); f.flow.lastDeliveryAt = f.T2; expectDeny("delivery-after-since", f, "flow-delivery");
        f = Fixture(); f.flow.previous.beaconMs = 1234290; expectDeny("beacon-mismatch", f, "flow-beacon");
        f = Fixture(); f.flow.previous.ms = f.T2 - 2501; expectDeny("fresh-2501", f, "flow-fresh");
        f = Fixture(); f.flow.previous.ms = f.T2 - 2500; assert(f.allow());
        f = Fixture(); f.w.last_action_ms = f.T2 - 1; expectDeny("decision-last", f, "decision", false, false, true);
        f = Fixture(); f.w.since_ms = f.T2; expectDeny("decision-since", f, "decision", false, false, true);
        f = Fixture(); f.w.repeated_tx = false; expectDeny("decision-tx", f, "decision", false, false, true);
        f = Fixture(); f.w.mcu_moved = false; expectDeny("decision-mcu", f, "decision", false, false, true);
        // Late recovery: a new receipt after the short tail is rejected (flow-burst).
        f = Fixture(); f.flow.lastHeavyBurstAt = 0; expectDeny("late-recovery", f, "flow-burst");
        printf("isolated negatives: 32 cases + RepeatedBeaconLoss positive, fresh fixture each, reasons checked\n");
    }

    // One-shot / no retry / no full-domain escalation after the opportunity.
    {
        Fixture f;
        MtkRxRescan mh{};
        mh.attempts = 1;
        mh.beginMainHome(f.current, f.w, f.T2, 2332604, 500);
        assert(mh.homeOnly && mh.fromMainWatchdog && mh.fromBeaconLoss);
        assert(mh.attempts == 2 && mh.deadline == f.T2 + 2500);
        assert(mh.reloadDecision.reloads == 1 && mh.reloadDecision.cap == 3);
        assert(!mh.available(f.current));
        Owner next = f.current; ++next.grant; ++next.token;
        assert(!mh.retryFull(next, f.T2 + 300, 2332604, 500, 0, 103));
        // A second mainHome with the consumed visit is rejected; no retry.
        const char *w2 = nullptr;
        assert(!f.allow(nullptr, nullptr, &mh));
        assert(!f.allow(nullptr, nullptr, &mh, 0, 1234291, nullptr, &w2));
        assert(w2 && !std::strcmp(w2, "visit-state"));
        // After a late successful recovery the visit is fromMainWatchdog;
        // a later MAIN RELOAD must not restart mainHome.
        assert(mh.returnedTo(next));
        mh.complete(mh.seq, f.T2 + 400, true, 2332700, 600, true);
        mh.observe(f.T2 + 500, true, 2332700, 600, f.T2 + 450, 103);
        mh.observe(f.T2 + 1500, true, 2332800, 700, f.T2 + 1450, 103);
        mh.observe(f.T2 + 2500, true, 2332900, 800, f.T2 + 2450, 103);
        mh.deferred = false;
        assert(mh.phase == MtkRxRescan::Restored);
        assert(!f.allow(nullptr, nullptr, &mh, 0, 1234291, nullptr, &w2));
        assert(w2 && !std::strcmp(w2, "visit-evidence"));
        printf("one-shot/no-retry: beginMainHome attempts=2 deadline=%llu reloads=1; second attempt denied visit-state; late Restored denied visit-evidence; retryFull=0\n",
               (unsigned long long)mh.deadline);
    }
    printf("late main-home field replay: all assertions passed\n");
    return 0;
}
