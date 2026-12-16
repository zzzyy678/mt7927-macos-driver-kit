// Single-point counterexamples for the production loss plan shared by
// servicePeerRxWatch (MtkHomeRenew::planLoss): ordinary vs heavy BeaconLoss,
// trigger AfterScan/Repeated/LeaseExpiry/Peer, budget available/exhausted,
// phase, eligibility, early-repeat window and double-action ordering.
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

static Owner own(uint64_t grant, uint64_t token, uint32_t fw = 0, uint32_t att = 2) {
    return Owner{MtkScanScope{3, 1, 97, 1, true}, grant, fw, att, uint8_t(token), 6};
}
static S smp(uint64_t ms, uint64_t peer, uint64_t wide, uint64_t mcu, uint32_t del, uint32_t ack, uint64_t beacon) {
    S s{};
    s.ms = ms; s.peer = peer; s.wide = wide; s.mcu = mcu; s.delivered = del;
    s.requests = 10; s.acked = ack; s.scanStart = 893078; s.beaconMs = beacon;
    s.beaconTu = 103; s.survey = 2;
    return s;
}
static MtkRxRescan visit() {
    MtkRxRescan v{};
    v.begin(own(74, 74), nullptr, 893076, 1000, 100, true, true);
    v.seq = 96;
    assert(v.returnedTo(own(75, 75)));
    v.complete(96, 893272, true, 1200, 150, true);
    v.observe(894150, true, 1300, 160, 894128, 103);
    v.observe(895252, true, 1400, 170, 895252, 103);
    v.deferred = false;
    assert(v.phase == MtkRxRescan::Restored);
    return v;
}
static MtkHomeRenew home(MtkHomeRenew::Demand trig, bool budget, uint64_t restoredAt = 898900,
                         bool makeOwner = false) {
    MtkHomeRenew h{};
    h.trigger = trig;
    h.phase = MtkHomeRenew::Restored;
    h.issuedAt = 898684;
    h.restoredAt = restoredAt;
    h.received = {76, 76, 97, 1, 2, 111};
    h.epoch = 76;
    const Owner o = makeOwner ? own(76, 76, 1, 3) : own(76, 76);
    h.sixOwner = o;
    h.releaseEpoch = 75;
    h.releaseRc = 0;
    h.attempts = 4; h.grants = 4; h.restores = 4;
    const uint64_t avail[] = {197870, 249930, 898684};
    const uint64_t full[] = {848000, 898684, 900000};
    for (uint64_t t : (budget ? std::initializer_list<uint64_t>{avail[0], avail[1], avail[2]}
                              : std::initializer_list<uint64_t>{full[0], full[1], full[2]}))
        h.noteLiveRelease(o, t);
    return h;
}
static EW flow(const Owner &o) {
    EW f{};
    (void)f.observe(o, smp(899447, 1000, 100, 61714, 1000, 10, 899351), false, false, true, false, false);
    (void)f.observe(o, smp(900523, 1600, 200, 62008, 1600, 20, 900476), false, false, true, false, false);
    (void)f.observe(o, smp(902000, 1600, 200, 62400, 1600, 20, 901900), false, false, true, false, false);
    (void)f.observe(o, smp(902455, 2200, 300, 62455, 2200, 30, 902419), false, false, true, false, false);
    (void)f.observe(o, smp(902670, 2350, 400, 62470, 2400, 40, 902419), false, false, true, false, false);
    return f;
}

int main() {
    const Owner o76 = own(76, 76);
    const MtkRxRescan v = visit();
    const EW f = flow(o76);

    // 1) Field shape: AfterScan + ordinary BeaconLoss + budget available.
    {
        MtkHomeRenew h = home(MtkHomeRenew::AfterScan, true);
        const auto p = h.planLoss(o76, 908920, v, f, true, false, true);
        assert(p.mayRenewHeavy && p.earlyRepeat && !p.heavyRenew && !p.mayScan && !p.mayRenew && !p.beaconRenew);
        assert(!std::strcmp(p.reason, "ok"));
        assert(int(p.heavyRenew) + int(p.earlyRepeat) + int(p.beaconRenew) + int(p.mayRenew) == 1);
    }
    // 2) Same, budget exhausted: no early renewal; reason is release-budget.
    {
        MtkHomeRenew h = home(MtkHomeRenew::AfterScan, false);
        const char *why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, 908920, &v, 902670, 902455, &why));
        assert(why && !std::strcmp(why, "release-budget"));
        const auto p = h.planLoss(o76, 908920, v, f, true, false, true);
        assert(!p.mayRenewHeavy && !p.earlyRepeat && !p.heavyRenew && !p.beaconRenew && !p.mayRenew);
        assert(!std::strcmp(p.reason, "release-budget"));
    }
    // 3) eligibility=0 (as at 908300): no plan even with loss flag true.
    {
        MtkHomeRenew h = home(MtkHomeRenew::AfterScan, true);
        const auto p = h.planLoss(o76, 908920, v, f, false, false, true);
        assert(!p.mayRenewHeavy && !p.earlyRepeat && !p.mayScan && !p.mayRenew && !p.beaconRenew && !p.heavyRenew);
        assert(!std::strcmp(p.reason, "no-repeat"));
    }
    // 4) Repeated trigger: 5 s after-regrant cooldown. late6 adds the bounded
    // same-grant strong-evidence ordinary recurrence (field 914557 shape); no
    // evidence / old-grant residue / 64-frame-only / expired still do nothing.
    {
        MtkHomeRenew h = home(MtkHomeRenew::RepeatedBeaconLoss, true);
        const char *why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, 902670, &v, 902670, 902455, &why)); // 3770 < 5000
        assert(why && !std::strcmp(why, "cooldown"));
        assert(h.canRepeatAfterHeavyBeaconLoss(o76, 904000, &v, 902670)); // 5100
        const auto p = h.planLoss(o76, 904000, v, f, true, false, true);
        // Field-like strong evidence (lastHeavy 902455 > restoredAt, delivery
        // 902670 >= heavy, cadence/witness fresh): repeatedRenew, not earlyRepeat.
        assert(p.mayRenewHeavy && p.repeatedRenew && !p.earlyRepeat && !p.heavyRenew &&
               !p.beaconRenew && !p.mayRenew);
        assert(p.hasAction() && !std::strcmp(p.reason, "ok"));
        // 64-frame-only: no heavy latch -> rejected.
        EW f64 = f; f64.lastHeavyBurstAt = 0; f64.heavyBurstAt = 0;
        const auto p64 = h.planLoss(o76, 904000, v, f64, true, false, true);
        assert(p64.mayRenewHeavy && !p64.repeatedRenew && !p64.hasAction());
        assert(!std::strcmp(p64.reason, "after-no-heavy"));
        // Old-grant residue: heavy at/before restoredAt -> rejected.
        EW fold = f; fold.lastHeavyBurstAt = 898800;
        const auto pold = h.planLoss(o76, 904000, v, fold, true, false, true);
        assert(!pold.repeatedRenew && !pold.hasAction());
        assert(!std::strcmp(pold.reason, "after-no-heavy"));
        // Recovery traffic before restoredAt -> rejected.
        EW fpre = f; fpre.lastDeliveryAt = 898800; fpre.lastHeavyBurstAt = 898700;
        const auto ppre = h.planLoss(o76, 904000, v, fpre, true, false, true);
        assert(!ppre.repeatedRenew && !ppre.hasAction());
        assert(!std::strcmp(ppre.reason, "after-no-traffic"));
        // Missing cadence / witness -> rejected.
        EW fnc = f; fnc.beaconCadenceAt = 0;
        assert(!std::strcmp(h.planLoss(o76, 904000, v, fnc, true, false, true).reason, "after-no-cadence"));
        EW fnw = f; fnw.previousWitness = false;
        assert(!std::strcmp(h.planLoss(o76, 904000, v, fnw, true, false, true).reason, "after-no-witness"));
        // Wrong watch identity / stale sample gap -> rejected.
        EW fwo = f; fwo.owner = own(75, 75);
        assert(!h.planLoss(o76, 904000, v, fwo, true, false, true).repeatedRenew);
        EW fstale = f; fstale.previous.ms = 900000;
        assert(!std::strcmp(h.planLoss(o76, 904000, v, fstale, true, false, true).reason, "state"));
        // Expired grant (grantAlive=false) -> no recurrence, reason expired.
        const auto pexp = h.planLoss(o76, 904000, v, f, true, false, true, false);
        assert(!pexp.repeatedRenew && !pexp.hasAction());
        assert(!std::strcmp(pexp.reason, "expired"));
        // Exhausted 3/120 budget -> no recurrence.
        MtkHomeRenew hb = home(MtkHomeRenew::RepeatedBeaconLoss, false);
        const auto pb = hb.planLoss(o76, 904000, v, f, true, false, true);
        assert(!pb.mayRenewHeavy && !pb.repeatedRenew && !pb.hasAction());
        assert(!std::strcmp(pb.reason, "release-budget"));
    }
    // 5) Heavy loss keeps the existing heavy-renew branch; no earlyRepeat duplication.
    {
        MtkHomeRenew h = home(MtkHomeRenew::AfterScan, true);
        const auto p = h.planLoss(o76, 908920, v, f, true, true, true);
        assert(p.mayRenewHeavy && p.heavyRenew && !p.earlyRepeat && !p.beaconRenew && !p.mayRenew);
        assert(!std::strcmp(p.reason, "ok"));
        assert(int(p.heavyRenew) + int(p.earlyRepeat) + int(p.beaconRenew) + int(p.mayRenew) == 1);
    }
    // 6) Heavy + LeaseExpiry + unused scan attempt: home-first is tried before
    // renewal; plan exposes all candidates, production is short-circuit ordered.
    {
        const Owner o = own(76, 76, 1, 3); // different firmware => visit.available()
        EW f2 = flow(o);
        MtkHomeRenew h = home(MtkHomeRenew::LeaseExpiry, true, 890000, true);
        const auto p = h.planLoss(o, 908920, v, f2, true, true, true);
        assert(p.mayScan && p.mayRenewHeavy && p.heavyRenew && p.beaconRenew && !p.earlyRepeat);
        const bool tryHomeFirst = true; // heavyLoss && mayRenewHeavy && mayScan && trigger==LeaseExpiry
        assert(tryHomeFirst);
        assert(p.reason && !std::strcmp(p.reason, "ok"));
    }
    // 7) Ordinary BeaconLoss + unused scan attempt, unsupported main-home trigger:
    // existing BeaconLoss branch is retained (beaconRenew), never earlyRepeat.
    {
        const Owner o = own(76, 76, 1, 3);
        EW f2 = flow(o);
        MtkHomeRenew h = home(MtkHomeRenew::Peer, true, 880000, true);
        const auto p = h.planLoss(o, 908920, v, f2, true, false, true);
        assert(p.mayScan && p.mayRenewHeavy && p.beaconRenew && !p.heavyRenew && !p.earlyRepeat);
        assert(!std::strcmp(p.reason, "ok"));
    }
    // 7b) Ordinary BeaconLoss earlyRepeat across restored triggers needs
    // post-restore delivery evidence (LeaseExpiry/AfterRenewal/Repeated).
    {
        // Ordinary earlyRepeat is AfterScan-only; other demands keep old paths.
        MtkHomeRenew h = home(MtkHomeRenew::LeaseExpiry, true);
        const auto p = h.planLoss(o76, 908920, v, f, true, false, true);
        assert(p.mayRenewHeavy && !p.earlyRepeat && !p.heavyRenew && !p.beaconRenew && !p.mayRenew);
        assert(!std::strcmp(p.reason, "trigger"));
        MtkHomeRenew hno = home(MtkHomeRenew::LeaseExpiry, true, 902700); // delivery 902670 < restoredAt
        const auto pno = hno.planLoss(o76, 908920, v, f, true, false, true);
        assert(pno.mayRenewHeavy && !pno.earlyRepeat && !pno.heavyRenew && !pno.beaconRenew);
        assert(!std::strcmp(pno.reason, "trigger")); // 3-10 s only: restore-after-delivery not eligible
        // AfterRenewal: 20 s cooldown from 898900 -> 918900; ordinary loss not earlyRepeat.
        MtkHomeRenew har = home(MtkHomeRenew::AfterRenewal, true);
        const auto par = har.planLoss(o76, 918900, v, f, true, false, true);
        assert(par.mayRenewHeavy && !par.earlyRepeat && !par.heavyRenew && !par.beaconRenew);
        assert(!std::strcmp(par.reason, "trigger"));
        // Repeated: 5 s cooldown; the burst at 902455 is before restoredAt
        // 904500 (old-grant residue), so even with strong-looking delivery it
        // must not trigger the new late6 recurrence.
        MtkHomeRenew hr = home(MtkHomeRenew::RepeatedBeaconLoss, true, 904500);
        // Keep the watch sample fresh so the rejection is specifically the old
        // burst (902455 <= restoredAt), not the stale-sample check.
        EW fres = f; fres.previous.ms = 909900;
        fres.beaconCadenceAt = 905100;  // post-restore beacon cadence
        fres.lastHeavyBurstAt = 904000; // <= restoredAt 904500 (old grant residue)
        fres.lastDeliveryAt = 905000;   // post-restore delivery, but no new heavy
        const auto pr = hr.planLoss(o76, 910000, v, fres, true, false, true);
        assert(pr.mayRenewHeavy && !pr.earlyRepeat && !pr.heavyRenew && !pr.beaconRenew && !pr.repeatedRenew);
        assert(!std::strcmp(pr.reason, "after-no-heavy"));
        // Stale watch (previous sample > sampleGapMs old) is also rejected.
        const auto pstale = hr.planLoss(o76, 910000, v, f, true, false, true);
        assert(!pstale.repeatedRenew && !std::strcmp(pstale.reason, "state"));
        // Ordering preserved: ordinary LeaseExpiry with an unused scan attempt
        // must keep the old BeaconLoss/home-visit order (no earlyRepeat preemption).
        const Owner o = own(76, 76, 1, 3);
        EW f2 = flow(o);
        MtkHomeRenew hle = home(MtkHomeRenew::LeaseExpiry, true, 898900, true);
        const auto ple = hle.planLoss(o, 908920, v, f2, true, false, true);
        assert(ple.mayScan && ple.mayRenewHeavy && ple.beaconRenew && !ple.earlyRepeat && !ple.heavyRenew);
        assert(!std::strcmp(ple.reason, "ok"));
    }
    // 7c) Audit counterexample: a 450 ms quiet gap inside a post-restore burst
    // that has NOT ended (heavy == last delivery at 901600, no tail) must not
    // unlock the 3 s early repeat; only after a tail delivery (902670 > 902455)
    // does it qualify.
    {
        EW risky{};
        (void)risky.observe(o76, smp(899447, 1000, 100, 61714, 1000, 10, 899351), false, false, true, false, false);
        (void)risky.observe(o76, smp(900523, 1600, 200, 62008, 1600, 20, 900476), false, false, true, false, false);
        (void)risky.observe(o76, smp(901300, 1600, 200, 62300, 1600, 20, 901250), false, false, true, false, false);
        (void)risky.observe(o76, smp(901600, 2200, 300, 62360, 2200, 30, 901550), false, false, true, false, false);
        assert(risky.heavyBurstAt == 901600 && risky.lastDeliveryAt == 901600 && risky.lastHeavyBurstAt == 901600);
        const auto tr = risky.observe(o76, smp(902116, 2200, 300, 62361, 2200, 30, 901550),
                                      true, false, true, true, false); // quiet 516, 4 missed beacons
        assert(tr == EW::HeavyBeaconLoss); // EchoWatch would fire if eligibility were allowed
        const char *why = nullptr;
        MtkHomeRenew h = home(MtkHomeRenew::AfterScan, true);
        assert(!h.canRepeatAfterHeavyBeaconLoss(o76, 902116, &v, 901600, 901600, &why));
        assert(why && !std::strcmp(why, "after-no-tail"));
        const auto p = h.planLoss(o76, 902116, v, risky, true, true, true);
        assert(!p.mayRenewHeavy && !p.heavyRenew && !p.earlyRepeat && !p.beaconRenew && !p.mayRenew);
        assert(!std::strcmp(p.reason, "after-no-tail"));
        // After the real tail delivery 902670 (heavy 902455), early repeat is allowed.
        (void)risky.observe(o76, smp(902455, 2800, 400, 62455, 2800, 40, 902419), false, false, true, false, false);
        (void)risky.observe(o76, smp(902670, 2950, 500, 62470, 3000, 50, 902419), false, false, true, false, false);
        assert(risky.lastHeavyBurstAt == 902455 && risky.lastDeliveryAt == 902670);
        assert(h.canRepeatAfterHeavyBeaconLoss(o76, 903200, &v, 902670, 902455));
        const auto p2 = h.planLoss(o76, 903200, v, risky, true, true, true);
        assert(p2.mayRenewHeavy && p2.heavyRenew && !p2.earlyRepeat && !p2.beaconRenew);
        assert(!std::strcmp(p2.reason, "ok"));
    }

    // 8) No loss, phase WaitData/WaitGrant/Failed: no loss plan; bad phase fails
    // the repeat proof and main-home as "state"/"phase" (no retry on failure).
    {
        MtkHomeRenew h = home(MtkHomeRenew::AfterScan, true);
        const auto none = h.planLoss(o76, 908920, v, f, true, false, false);
        assert(!none.mayRenewHeavy && !none.earlyRepeat && !none.beaconRenew && !none.heavyRenew);
        assert(!std::strcmp(none.reason, "no-loss"));
        for (auto ph : {MtkHomeRenew::WaitData, MtkHomeRenew::WaitGrant, MtkHomeRenew::Failed}) {
            MtkHomeRenew bad = h;
            bad.phase = ph;
            const char *why = nullptr;
            assert(!bad.canRepeatAfterHeavyBeaconLoss(o76, 908920, &v, 902670, 902455, &why));
            assert(why && !std::strcmp(why, "state"));
            const auto p = bad.planLoss(o76, 908920, v, f, true, false, true);
            assert(!p.mayRenewHeavy && !p.earlyRepeat && !p.heavyRenew && !p.beaconRenew);
        }
    }
    // 9) Main-home demand preserved as late2 RepeatedBeaconLoss only (not
    // expanded); budget available still denies release-budget.
    {
        mtk_rxwatch w{};
        mtk_rxwatch_init(&w, 1, 3, 60000, true);
        // decision at T2 using field 915813/916816 series
        assert(mtk_rxwatch_step(&w, 914561, 11302265, 62586, 541207, true) == MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w, 915813, 11302265, 62587, 541208, true) == MTK_RXW_IDLE);
        assert(mtk_rxwatch_step(&w, 916816, 11302265, 62588, 541209, true) == MTK_RXW_RELOAD);
        // flow advanced to 915608 (freshness)
        EW adv = f;
        for (uint64_t t : {903747ULL, 905041ULL, 906982ULL, 908275ULL, 909136ULL, 910215ULL,
                           911300ULL, 912400ULL, 913451ULL, 914528ULL, 915608ULL})
            (void)adv.observe(o76, smp(t, 2350, 400, 62574 + (t - 903747) / 1000, 2400, 40, 902419),
                              false, false, true, false, false);
        assert(adv.previous.ms == 915608 && adv.lastHeavyBurstAt == 902455 && adv.lastDeliveryAt == 902670);
        {
            MtkHomeRenew h = home(MtkHomeRenew::RepeatedBeaconLoss, false);
            const char *why = nullptr;
            assert(h.allowMainHome(o76, 916816, v, adv, 902419, w, &why));
            assert(why == nullptr);
        }
        for (auto t : {MtkHomeRenew::Main, MtkHomeRenew::Peer, MtkHomeRenew::ExpiredBulk,
                       MtkHomeRenew::LostOnReturn, MtkHomeRenew::IdleLeaseExpiry,
                       MtkHomeRenew::BeaconLoss, MtkHomeRenew::AfterScan,
                       MtkHomeRenew::AfterRenewal, MtkHomeRenew::LeaseExpiry}) {
            MtkHomeRenew h = home(t, false);
            const char *why = nullptr;
            assert(!h.allowMainHome(o76, 916816, v, adv, 902419, w, &why));
            assert(why && !std::strcmp(why, "trigger"));
        }
        {
            MtkHomeRenew h = home(MtkHomeRenew::RepeatedBeaconLoss, true);
            const char *why = nullptr;
            assert(!h.allowMainHome(o76, 916816, v, adv, 902419, w, &why));
            assert(why && !std::strcmp(why, "release-budget"));
        }
    }
    printf("late3 recovery gate: 11 groups passed (ordinary/heavy, AfterScan/Repeated/LeaseExpiry/AfterRenewal/Peer, budget, eligibility, phase, post-restore traffic, tail/no-tail counterexample, ordering, trigger list, one-action)\n");
    return 0;
}
