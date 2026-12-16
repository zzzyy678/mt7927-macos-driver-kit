#include <cassert>
#include <cstring>
#include <cstdint>
#include "MtkHomeRenew.hpp"

static uint64_t beaconAt(uint64_t now) {
    return now - now % 100; // 100 TU beacon cadence, rounded to the latest 100 ms
}

static bool flowSample(MtkHomeRenew &renew, const MtkRxRescan::Owner &owner, uint64_t now,
                       uint64_t notBefore, uint32_t rx, uint32_t tx, uint64_t peer,
                       uint64_t beacon, bool eligible = true) {
    return renew.expiryFlowDue(owner, now, notBefore, rx, tx, peer, beacon, 100, eligible);
}

// RF3 grant 88: two live MAIN watchdog samples after a short-lived
// restoration. Old home proof belongs to grant 83, not to grant 88.
static void repeatMainHome() {
    using Owner = MtkRxRescan::Owner;
    Owner on{{3, 1, 97, 1, true}, 88, 0, 2, 88, 3};
    auto old = on;
    old.grant = old.token = 82;
    MtkRxRescan visit{};
    visit.begin(old, nullptr, 1438000, 2051591, 100, true, true);
    visit.seq = 104;
    ++old.grant; ++old.token;
    assert(visit.returnedTo(old));
    visit.complete(104, 1438291, true, 2060000, 110, true);
    visit.observe(1439214, true, 2122856, 120, 1439073, 103);
    visit.observe(1440216, true, 2192852, 130, 1440200, 103);
    visit.deferred = false;
    assert(visit.restoredOn(old) && !visit.available(on));
    MtkHomeRenew h{};
    h.trigger = MtkHomeRenew::RepeatedBeaconLoss;
    h.phase = MtkHomeRenew::Restored;
    h.issuedAt = 1615793;
    h.received = {88, 88, 97, 1, 2, 111};
    h.epoch = 88;
    h.sixOwner = on;
    h.releaseEpoch = 87;
    const unsigned releases[] = {1447813, 1478539, 1575022, 1585282, 1615793};
    for (auto t : releases) {
        assert(h.liveReleaseAvailable(old, t));
        h.noteLiveRelease(old, t);
        ++old.grant; ++old.token;
    }
    MtkRxRescan::EchoWatch flow{};
    flow.owner = on;
    flow.sampled = flow.previousWitness = true;
    flow.previous.ms = 1618739;
    flow.previous.beaconMs = 1616535;
    flow.heavyBurstAt = 1616557;
    flow.lastDeliveryAt = 1616776;
    mtk_rxwatch w{};
    mtk_rxwatch_init(&w, 1, 3, 60000, true);
    constexpr uint64_t now = 1619136;
    assert(mtk_rxwatch_step(&w, 1616880, 10909132, 66407, 504322, true) == MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&w, 1617883, 10909132, 66408, 504323, true) == MTK_RXW_IDLE);
    const auto pending = w;
    assert(mtk_rxwatch_step(&w, now, 10909132, 66409, 504324, true) == MTK_RXW_RELOAD);
    for (h.restoredAt = h.issuedAt; h.restoredAt <= 1616880; ++h.restoredAt) {
        assert(!h.canRepeat(on, now) && !h.canRepeatAfterHeavyBeaconLoss(on, now, &visit));
        assert(h.allowMainHome(on, now, visit, flow, 1616535, w));
    }
    h.restoredAt = 1616880;
    assert(!h.allowMainHome(on, now, visit, flow, 1616535, pending));
    for (int i = 0; i < 23; ++i) {
        auto o = on; auto v = visit; auto f = flow; auto r = h; auto a = w;
        auto beacon = f.previous.beaconMs;
        switch (i) {
            case 0: ++o.keyInstalls; break;
            case 1: ++v.owner.firmware; break;
            case 2: ++v.owner.attempt; break;
            case 3: ++v.owner.scope.link; break;
            case 4: ++v.owner.keyInstalls; break;
            case 5: v.fromMainWatchdog = true; break;
            case 6: v.homeTerminal = false; break;
            case 7: v.proofWindows = 1; break;
            case 8: v.command = -11; break;
            case 9: v.deferred = true; break;
            case 10: ++r.received.token; break;
            case 11: r.trigger = MtkHomeRenew::Peer; break;
            case 12: r.liveReleaseTimes[r.nextLiveRelease] = 0; break;
            case 13: f.heavyBurstAt = r.issuedAt; break;
            case 14: f.lastDeliveryAt = now; break;
            case 15: beacon = now; break;
            case 16: ++f.owner.grant; break;
            case 17: a.allow_reload = false; break;
            case 18: --a.last_action_ms; break;
            case 19: r.phase = MtkHomeRenew::WaitData; break;
            case 20: f.previousWitness = false; break;
            case 21: ++v.owner.scope.channel; break;
            case 22: r.received.width = 1; break;
        }
        assert(!r.allowMainHome(o, now, v, f, beacon, a));
    }
    visit.beginMainHome(on, w, now, 10317156, 500);
    visit.seq = 105;
    assert(visit.homeOnly && visit.fromMainWatchdog && visit.fromBeaconLoss);
    assert(visit.attempts == 2 && visit.deadline == now + 2500 && visit.reloadDecision.reloads == 1);
    auto timeout = visit;
    timeout.observe(now+2500, true, 10317156, 500);
    assert(timeout.shouldReload(true, false, 10317156, 500));
    assert(!timeout.shouldReload(false, false, 10317156, 500));
    assert(!timeout.shouldReload(true, true, 10317156, 500));
    Owner next = on;
    ++next.grant;
    assert(!visit.returnedTo(next));
    ++next.token;
    auto changed = next;
    ++changed.keyInstalls;
    assert(!visit.returnedTo(changed) && visit.returnedTo(next));
    visit.complete(104, now+260, true, 10317156, 500);
    assert(visit.phase == MtkRxRescan::Scanning);
    auto missing = visit;
    missing.complete(105, now+280, false, 10317156, 500, true);
    assert(!missing.retryFull(next, now+300, 10317156, 500, 0, 103));
    assert(missing.shouldReload(true, false, 10317156, 500));
    visit.complete(105, now+300, true, 10317156, 500, true);
    auto stuck = visit;
    stuck.observe(now+3300, true, 10317156, 500);
    assert(!stuck.retryFull(next, now+3300, 10317156, 500, 0, 103));
    assert(stuck.shouldReload(true, false, 10317156, 500));
    assert(!stuck.shouldReload(true, false, 10317166, 510));
    visit.observe(now+1000, true, 10317165, 510, now+950, 103);
    assert(visit.phase == MtkRxRescan::Proving);
    visit.observe(now+2000, true, 10317185, 520, now+950, 103);
    assert(visit.phase == MtkRxRescan::Proving);
    visit.observe(now+3000, true, 10317195, 530, now+2950, 103);
    visit.deferred = false;
    assert(visit.restoredOn(next) && !visit.available(next));
    assert(!h.allowMainHome(on, now, visit, flow, 1616535, w));
}

int main() {
    repeatMainHome();
    // Match the firmware's 600 s RF3 grant: command at 1,000 ms, grant
    // observed 124 ms later, with the response carrying a 600,000 ms duration.
    MtkJoinParkGrant grant{};
    const uint8_t bssid[6] = {0, 1, 2, 3, 4, 5};
    grant.request(1000, 0, 8, 97, bssid, 600000, 3);
    grant.lastRequest = {grant.epoch, 8, 97, 1, 2, 111};
    uint8_t tlv[20] = {};
    tlv[2] = 20;
    tlv[4] = 0;
    tlv[5] = 8;
    tlv[7] = 97;
    tlv[8] = 1;
    tlv[9] = 3;
    tlv[10] = 2;
    tlv[11] = 111;
    tlv[14] = 1;
    const uint32_t durationMs = 600000;
    tlv[16] = uint8_t(durationMs);
    tlv[17] = uint8_t(durationMs >> 8);
    tlv[18] = uint8_t(durationMs >> 16);
    tlv[19] = uint8_t(durationMs >> 24);
    grant.observe(1124, tlv, sizeof(tlv));
    assert(grant.granted);
    assert(grant.deadline == 601000);
    assert(grant.notBeforeExpiry() == 601124);

    const MtkRxRescan::Owner owner{{4, 5, 97, 1, true}, grant.epoch, 7, 3, 8, 4};
    MtkHomeRenew renew{};
    uint32_t rx = 1000, tx = 2000;
    uint64_t peer = 3000;
    const uint64_t early = grant.notBeforeExpiry() - MtkHomeRenew::expiryLeadMs;
    assert(early > grant.deadline - MtkHomeRenew::expiryLeadMs);
    for (uint64_t now = early - 3000; now < early; now += 200) {
        rx += 12;
        tx += 12;
        peer += 12;
        assert(!flowSample(renew, owner, now, grant.notBeforeExpiry(), rx, tx, peer, beaconAt(now)));
    }
    assert(!flowSample(renew, owner, early - 1, grant.notBeforeExpiry(), ++rx, ++tx, ++peer, beaconAt(early - 1)));
    assert(flowSample(renew, owner, early, grant.notBeforeExpiry(), rx += 12, tx += 12, peer += 12, beaconAt(early)));
    assert(!MtkHomeRenew::inExpiryRenewalWindow(early, 0));
    renew.trigger = MtkHomeRenew::LeaseExpiry;
    renew.beaconProofAfter = early;
    assert(!renew.beaconRecoveryProof(early + 200, early));
    assert(!renew.beaconRecoveryProof(early + 100, early + 200));
    assert(renew.beaconRecoveryProof(early + 200, early + 100));
    MtkHomeRenew restored{};
    restored.phase = MtkHomeRenew::Restored;
    restored.sixOwner = owner;
    restored.restoredAt = 120000;
    restored.noteLiveRelease(owner, 130000);
    restored.noteLiveRelease(owner, 135000);
    auto otherOwner = owner;
    ++otherOwner.keyInstalls;
    assert(!restored.canRepeat(owner, 139999, MtkHomeRenew::beaconRepeatMs));
    assert(restored.canRepeat(owner, 140000, MtkHomeRenew::beaconRepeatMs));
    assert(!restored.canRepeat(otherOwner, 140000, MtkHomeRenew::beaconRepeatMs));
    assert(!restored.canRepeat(owner, 140000));
    restored.noteLiveRelease(owner, 145000);
    assert(!restored.canRepeat(owner, 150000, MtkHomeRenew::beaconRepeatMs));
    assert(!restored.liveReleaseAvailable(owner, 249999));
    assert(restored.liveReleaseAvailable(owner, 250000));
    auto laterGrant = owner;
    ++laterGrant.grant;
    ++laterGrant.token;
    assert(!restored.liveReleaseAvailable(laterGrant, 249999));
    assert(restored.liveReleaseAvailable(otherOwner, 249999));
    restored.noteLiveRelease(laterGrant, 250000);
    assert(!restored.liveReleaseAvailable(laterGrant, 254999));
    assert(restored.liveReleaseAvailable(laterGrant, 255000));
    assert(restored.liveReleases == 4);
    restored.trigger = MtkHomeRenew::RepeatedBeaconLoss;
    restored.beaconProofAfter = 150200;
    assert(!restored.beaconRecoveryProof(150300, 150200));
    assert(restored.beaconRecoveryProof(150300, 150250));
    restored.phase = MtkHomeRenew::Failed;
    assert(restored.needsBeaconFallback(owner, restored.packetsAtGrant));

    // The field trace lost RX at 855223 ms, after the expiry renewal had
    // restored live traffic on a new grant. Its earlier scan was consumed.
    MtkHomeRenew afterExpiry{};
    auto renewedOwner = owner;
    ++renewedOwner.grant;
    ++renewedOwner.token;
    afterExpiry.trigger = MtkHomeRenew::LeaseExpiry;
    afterExpiry.sixOwner = renewedOwner;
    afterExpiry.phase = MtkHomeRenew::WaitData;
    assert(!afterExpiry.canRepeatAfterHeavyBeaconLoss(renewedOwner, 855223));
    afterExpiry.phase = MtkHomeRenew::Restored;
    afterExpiry.restoredAt = 845000;
    afterExpiry.noteLiveRelease(renewedOwner, 845100);
    assert(afterExpiry.canRepeatAfterHeavyBeaconLoss(renewedOwner, 855223));
    assert(!afterExpiry.canRepeatAfterHeavyBeaconLoss(owner, 855223));
    auto atLimit = afterExpiry;
    atLimit.noteLiveRelease(renewedOwner, 846000);
    atLimit.noteLiveRelease(renewedOwner, 847000);
    assert(!atLimit.canRepeatAfterHeavyBeaconLoss(renewedOwner, 855223));
    assert(atLimit.canRepeatAfterHeavyBeaconLoss(renewedOwner, 965100));
    afterExpiry.trigger = MtkHomeRenew::RepeatedBeaconLoss;
    assert(!afterExpiry.canRepeatAfterHeavyBeaconLoss(renewedOwner, 849999));
    assert(afterExpiry.canRepeatAfterHeavyBeaconLoss(renewedOwner, 850000));
    assert(afterExpiry.canRepeatAfterHeavyBeaconLoss(renewedOwner, 855223));
    afterExpiry.trigger = MtkHomeRenew::AfterScan;
    assert(!afterExpiry.canRepeatAfterHeavyBeaconLoss(renewedOwner, 855223));
    assert(afterExpiry.canRepeatAfterHeavyBeaconLoss(renewedOwner, 865000));
    // The publication at 1272050 already showed Restored, so use it
    // as a conservative upper bound on the actual restoration time.
    {
        auto next=renewedOwner;
        next.grant=101; next.token=101;
        auto prior=next; --prior.grant; --prior.token;
        MtkRxRescan visit{};
        visit.begin(prior,nullptr,938390,10,10,true,true);
        visit.seq=122;
        visit.complete(122,938586,true,10,10,true);
        visit.observe(939739,true,100,110,939672,103);
        visit.observe(940741,true,200,210,940694,103);
        visit.deferred=false;
        assert(visit.restoredOn(prior));
        MtkHomeRenew h{};
        h.trigger=MtkHomeRenew::AfterScan;
        h.phase=MtkHomeRenew::Restored;
        h.sixOwner=next; h.restoredAt=1272050; h.releaseEpoch=100;
        h.noteLiveRelease(prior,1271257);
        // New 3-10 s early window: require post-restore heavy + tail delivery.
        // 1275050 is exactly restoredAt+3000.
        {
            const char *why = nullptr;
            assert(!h.canRepeatAfterHeavyBeaconLoss(next,1275049,&visit,1275000,1274900,&why)); // <3 s
            assert(why && !std::strcmp(why, "cooldown"));
            assert(h.canRepeatAfterHeavyBeaconLoss(next,1275050,&visit,1275000,1274900)); // heavy 1274900, tail 1275000
            assert(!h.canRepeatAfterHeavyBeaconLoss(next,1275050,&visit,1275000,0,&why)); // no heavy (64-511 pkts only)
            assert(why && !std::strcmp(why, "after-no-heavy"));
            assert(!h.canRepeatAfterHeavyBeaconLoss(next,1275050,&visit,1275000,1275000,&why)); // heavy==delivery, no tail
            assert(why && !std::strcmp(why, "after-no-tail"));
            assert(!h.canRepeatAfterHeavyBeaconLoss(next,1275050,&visit,1275100,1274900,&why)); // future delivery
            assert(why && !std::strcmp(why, "after-no-traffic"));
            assert(!h.canRepeatAfterHeavyBeaconLoss(next,1275050,&visit,0,1274900,&why)); // zero delivery
            assert(why && !std::strcmp(why, "after-no-traffic"));
            assert(!h.canRepeatAfterHeavyBeaconLoss(next,1275050,&visit,1275000,1272000,&why)); // heavy before restore
            assert(why && !std::strcmp(why, "after-no-heavy"));
        }
        // Original 10 s after-scan rule preserved: 781d restoredAt=1272050,
        // heavy=delivery=1282849 (no tail), t=1283809 (>10 s) must still allow
        // the old HeavyBeaconLoss.
        assert(!h.canRepeat(next,1283809)); // general 30 s rule remains unchanged
        assert(h.canRepeatAfterHeavyBeaconLoss(next,1283809,&visit));
        assert(h.canRepeatAfterHeavyBeaconLoss(next,1283809,&visit,1282849,1282849));
        for (int i=0;i<16;++i) {
            auto a=h; auto v=visit; auto o=next;
            switch(i) {
              case 0: ++o.keyInstalls; a.sixOwner=o; break;
              case 1: ++o.attempt; a.sixOwner=o; break;
              case 2: ++o.firmware; a.sixOwner=o; break;
              case 3: ++o.grant; a.sixOwner=o; break;
              case 4: o.token=prior.token; a.sixOwner=o; break;
              case 5: v.homeOnly=false; break;
              case 6: v.homeTerminal=false; break;
              case 7: v.proofWindows=1; break;
              case 8: v.deferred=true; break;
              case 9: v.fromMainWatchdog=true; break;
              case 10: v.command=-1; break;
              case 11: a.phase=MtkHomeRenew::WaitData; break;
              case 12: a.releaseEpoch=99; break;
              case 13: a.noteLiveRelease(next,1271300); a.noteLiveRelease(next,1271350); break;
              case 14: v.fromBeaconLoss=false; break;
              case 15: v.phase=MtkRxRescan::NoRx; break;
            }
            assert(!a.canRepeatAfterHeavyBeaconLoss(o,1283809,&v,1282849,1282849));
        }
        // Synthetic counts, field timing. 781d heavy=delivery=1282849 (no tail);
        // after the old 10 s window, t=1283809 must still return HeavyBeaconLoss.
        using W=MtkRxRescan::EchoWatch;
        W w{};
        W::Sample t{1282635,1000,1000,10,1000,0,4,938391,1282616,100,1};
        assert(w.observe(next,t,true)==W::None);
        t.ms=1282849; t.beaconMs=1282719; t.peer+=700; t.wide+=700;
        t.delivered+=700; t.acked+=5; ++t.mcu;
        assert(w.observe(next,t,true)==W::None);
        // No 1283062 tail receipt: heavy == last delivery == 1282849.
        auto original=w; t.ms=1283809;
        assert(original.observe(next,t,h.canRepeatAfterHeavyBeaconLoss(next,t.ms,0,1282849,1282849),false,true,true)==W::None);
        assert(w.observe(next,t,h.canRepeatAfterHeavyBeaconLoss(next,t.ms,&visit,1282849,1282849),false,true,true)==W::HeavyBeaconLoss);
        assert(!w.usedEarlyThreshold);
    }
    renew.markExpiryAttempt(owner.grant);
    assert(!flowSample(renew, owner, grant.notBeforeExpiry() + 200, grant.notBeforeExpiry(), rx += 12,
                       tx += 12, peer += 12, beaconAt(grant.notBeforeExpiry() + 200)));

    // Neither case qualifies for the bidirectional traffic path. Idle
    // renewal requires the proven firmware deadline and quiet counters.
    MtkHomeRenew oneWay{};
    rx = 4000; tx = 5000; peer = 6000;
    for (uint64_t now = grant.notBeforeExpiry() - 3000; now <= grant.notBeforeExpiry(); now += 200) {
        tx += 100;
        assert(!flowSample(oneWay, owner, now, grant.notBeforeExpiry(), rx, tx, peer, beaconAt(now)));
        assert(!oneWay.idleExpiryDue(owner, now, grant.notBeforeExpiry(), 100));
    }
    MtkHomeRenew idle{};
    const uint64_t deadline = grant.notBeforeExpiry();
    for (uint64_t now = deadline - 3000; now < deadline; now += 200) {
        assert(!flowSample(idle, owner, now, deadline, rx, tx, peer, beaconAt(now)));
        assert(!idle.idleExpiryDue(owner, now, deadline, 100));
    }
    assert(!flowSample(idle, owner, deadline, deadline, rx, tx, peer, beaconAt(deadline)));
    assert(idle.idleExpiryDue(owner, deadline, deadline, 100));
    assert(!idle.idleExpiryDue(owner, deadline, 0, 100));
    assert(!idle.idleExpiryDue(owner, deadline + 200, deadline, 100));
    assert(!idle.idleExpiryDue(otherOwner, deadline, deadline, 100));
    idle.markExpiryAttempt(owner.grant);
    assert(!idle.idleExpiryDue(owner, deadline, deadline, 100));
    idle.phase = MtkHomeRenew::WaitData;
    idle.trigger = MtkHomeRenew::IdleLeaseExpiry;
    idle.beaconProofAfter = deadline;
    assert(!idle.finishIdleRenewal(deadline + 200, deadline));
    assert(idle.finishIdleRenewal(deadline + 200, deadline + 100));
    assert(idle.phase == MtkHomeRenew::Idle && idle.idleHomeConfirmations == 1 && !idle.restores);
    assert(!idle.finishIdleRenewal(deadline + 300, deadline + 200));

    // Stale beacons do not qualify. If eligibility disappears for a scan,
    // the old traffic window is discarded and must be rebuilt after return.
    MtkHomeRenew staleBeacon{};
    for (uint64_t now = grant.notBeforeExpiry() - 3000; now <= grant.notBeforeExpiry(); now += 200) {
        rx += 100; tx += 100; peer += 100;
        assert(!flowSample(staleBeacon, owner, now, grant.notBeforeExpiry(), rx, tx, peer,
                           grant.notBeforeExpiry() - 3000));
    }
    assert(!staleBeacon.idleExpiryDue(owner, deadline, deadline, 100));
    MtkHomeRenew scanPause{};
    for (uint64_t now = grant.notBeforeExpiry() - 3000; now < grant.notBeforeExpiry() - 1000; now += 200) {
        rx += 100; tx += 100; peer += 100;
        assert(!flowSample(scanPause, owner, now, grant.notBeforeExpiry(), rx, tx, peer, beaconAt(now)));
    }
    assert(!flowSample(scanPause, owner, grant.notBeforeExpiry() - 800, grant.notBeforeExpiry(), rx, tx,
                       peer, beaconAt(grant.notBeforeExpiry() - 800), false));
    for (uint64_t now = grant.notBeforeExpiry() - 600; now < grant.notBeforeExpiry() + 1400; now += 200) {
        rx += 100; tx += 100; peer += 100;
        assert(!flowSample(scanPause, owner, now, grant.notBeforeExpiry(), rx, tx, peer, beaconAt(now)));
    }
    rx += 100; tx += 100; peer += 100;
    assert(flowSample(scanPause, owner, grant.notBeforeExpiry() + 1400, grant.notBeforeExpiry(),
                      rx, tx, peer, beaconAt(grant.notBeforeExpiry() + 1400)));

    // A key-install generation change invalidates the previous association
    // window; a different lease epoch is also never credited to the old one.
    MtkHomeRenew rekey{};
    rx = tx = 0; peer = 0;
    for (uint64_t now = grant.notBeforeExpiry() - 3000; now < grant.notBeforeExpiry() - 1000; now += 200) {
        rx += 100; tx += 100; peer += 100;
        assert(!flowSample(rekey, owner, now, grant.notBeforeExpiry(), rx, tx, peer, beaconAt(now)));
    }
    auto changedKey = owner;
    ++changedKey.keyInstalls;
    assert(!flowSample(rekey, changedKey, grant.notBeforeExpiry(), grant.notBeforeExpiry(), rx += 100,
                       tx += 100, peer += 100, beaconAt(grant.notBeforeExpiry())));
    for (uint64_t now = grant.notBeforeExpiry() + 200; now < grant.notBeforeExpiry() + 2000; now += 200) {
        rx += 100; tx += 100; peer += 100;
        assert(!flowSample(rekey, changedKey, now, grant.notBeforeExpiry(), rx, tx, peer, beaconAt(now)));
    }
    rx += 100; tx += 100; peer += 100;
    assert(flowSample(rekey, changedKey, grant.notBeforeExpiry() + 2000, grant.notBeforeExpiry(),
                      rx, tx, peer, beaconAt(grant.notBeforeExpiry() + 2000)));
}
