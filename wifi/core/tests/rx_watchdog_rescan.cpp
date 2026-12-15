#include <cassert>
#include <initializer_list>
#include "MtkRxRescan.hpp"

int main() {
    const MtkRxRescan::Owner owner{{3, 1, 97, 1, true}, 2, 0, 2, 2, 3};
    auto later = owner;
    ++later.attempt;
    auto groupRekeyed = owner;
    ++groupRekeyed.keyInstalls;
    assert(!(groupRekeyed == owner));

    // An authorized RF3 sweep delivered two windows on a dwell. It then
    // finished and the observed home beacon and application delivery froze.
    MtkRxRescan dwell;
    dwell.begin(owner, nullptr, 904749, 9597787, 5000, true);
    dwell.seq = 39;
    dwell.observe(907095, true, 9624210, 5010, 902723);
    dwell.observe(908098, true, 9683060, 5020, 902723);
    dwell.complete(39, 917962, true, 10199867, 6000);
    assert(dwell.phase == MtkRxRescan::Proving && dwell.proofWindows == 0);
    auto recovered = dwell;
    recovered.observe(918900, true, 10199960, 6010, 918790);
    recovered.observe(919800, true, 10200000, 6020, 919750);
    assert(recovered.phase == MtkRxRescan::Restored);
    dwell.observe(921882, true, 10199867, 6000, 902723);
    assert(dwell.phase == MtkRxRescan::NoRx && !dwell.shouldReload(true, false, 10199867, 6000));
    assert(!dwell.lostOnReturn(owner, 10199867, 6000, 902723));
    dwell.deferred = false;
    assert(dwell.lostOnReturn(owner, 10199867, 6000, 902723));
    assert(!dwell.lostOnReturn(groupRekeyed, 10199867, 6000, 902723));
    assert(!dwell.lostOnReturn(owner, 10199867, 6000, 921811));
    assert(!dwell.lostOnReturn(owner, 10199868, 6001, 902723));
    MtkRxRescan quiet;
    quiet.begin(owner, nullptr, 904749, 100, 10, true);
    quiet.seq = 39;
    quiet.complete(39, 917962, true, 100, 10);
    quiet.observe(921882, true, 100, 10, 902723);
    quiet.deferred = false;
    assert(!quiet.lostOnReturn(owner, 100, 10, 902723));

    // The short passive recovery is restricted to confirmed beacon loss.
    // It may only release the full scan after a terminal firmware receipt.
    MtkRxRescan home;
    home.begin(owner, nullptr, 10000, 100, 10, true, true);
    home.seq = 5;
    assert(home.homeOnly && !home.homeTerminal);
    home.complete(4, 10170, false, 100, 10, true);
    assert(home.phase == MtkRxRescan::Scanning && !home.homeTerminal);
    auto migrating = home;
    assert(!migrating.returnedTo(owner));
    auto regranted = owner;
    ++regranted.grant;
    ++regranted.token;
    auto differentKeys = regranted;
    ++differentKeys.keyInstalls;
    assert(!migrating.returnedTo(differentKeys));
    auto unrelatedGrant = regranted;
    ++unrelatedGrant.grant;
    assert(!migrating.returnedTo(unrelatedGrant));
    assert(migrating.returnedTo(regranted) && migrating.owner == regranted);
    migrating.complete(5, 10200, true, 150, 40);
    migrating.observe(11200, true, 200, 80, 11180, 100);
    migrating.observe(12200, true, 300, 160, 12180, 100);
    assert(migrating.phase == MtkRxRescan::Restored);
    assert(!migrating.returnedTo(unrelatedGrant));
    auto unknown = home;
    unknown.observe(30000, true, 100, 10);
    assert(unknown.phase == MtkRxRescan::NoReceipt);
    assert(!unknown.retryFull(owner, 30000, 100, 10, 9000, 100));
    auto cancelled = home;
    cancelled.complete(5, 10200, false, 100, 10, true);
    assert(!cancelled.retryFull(groupRekeyed, 10200, 100, 10, 9000, 100));
    assert(cancelled.retryFull(owner, 10200, 100, 10, 9000, 100));
    assert(!cancelled.homeOnly && cancelled.attempts == 1 && cancelled.pending());

    home.complete(5, 10200, true, 150, 40);
    home.observe(11200, true, 200, 80, 11180, 100);
    auto homeReturned = home;
    homeReturned.observe(12200, true, 300, 160, 12180, 100);
    assert(homeReturned.phase == MtkRxRescan::Restored);
    assert(!homeReturned.retryFull(owner, 12200, 300, 160, 12180, 100));
    home.observe(13200, true, 201, 81, 11180, 100);
    assert(home.phase == MtkRxRescan::NoRx);
    auto lateHome = home;
    assert(!lateHome.retryFull(owner, 13400, 280, 100, 13380, 100));
    assert(home.retryFull(owner, 13200, 201, 81, 11180, 100));
    assert(!home.homeOnly && home.pending());

    // December 15, C044BE23. The passive visit ended at 2118144 ms.
    // The proof clock started on return (2121236 - proofMs), 92 ms later.
    // RX observations and beacon times are from the trace. Peer counts
    // and the counters at return are synthetic, not MAIN ring releases.
    {
        auto beforeVisit = owner;
        beforeVisit.grant = beforeVisit.token = 206;
        auto afterVisit = beforeVisit;
        afterVisit.grant = afterVisit.token = 207;
        MtkRxRescan visit;
        visit.begin(beforeVisit, nullptr, 2117947, 12167403, 100, true, true);
        visit.seq = 82;
        assert(visit.returnedTo(afterVisit));
        visit.complete(82, 2118236, true, 12167500, 120, true);
        assert(visit.deadline == 2121236);
        visit.observe(2118627, true, 12189548, 200, 2118597, 103);
        assert(visit.phase == MtkRxRescan::Proving && visit.proofWindows == 1);
        auto stalledPeer = visit;
        stalledPeer.observe(2119630, true, 12245354, 200, 2119622, 103);
        assert(stalledPeer.phase == MtkRxRescan::Proving && stalledPeer.proofWindows == 1);
        auto staleBeacon = visit;
        staleBeacon.observe(2119630, true, 12245354, 300, 2118597, 103);
        assert(staleBeacon.phase == MtkRxRescan::Proving);
        visit.observe(2119630, true, 12245354, 300, 2119622, 103);
        assert(visit.phase == MtkRxRescan::Restored && visit.proofWindows == 2);
        assert(!visit.retryFull(afterVisit, 2120633, 12301942, 400, 2120442, 103));
        visit.deferred = false;
        assert(!visit.recentHome(beforeVisit, 2120633));
        assert(visit.recentHome(afterVisit, 2128236));
        assert(!visit.recentHome(afterVisit, 2128237));
    }

    // Reproduce the two-stage recovery. Timings and RX deltas follow the
    // field trace. Peer counters are synthetic, the firmware sequence wraps.
    MtkRxRescan revisit;
    revisit.begin(owner, nullptr, 1000, 90, 10, true, true);
    revisit.seq = 255;
    assert(revisit.returnedTo(regranted));
    revisit.complete(255, 1288, true, 100, 20, true);
    revisit.observe(1391, true, 500, 220, 1298, 103);
    assert(!revisit.homeRelapsed(3391, 500, 220, 1298, 103));
    revisit.observe(2643, true, 19560, 1100, 1916, 103);
    assert(revisit.phase == MtkRxRescan::Proving && revisit.proofWindows == 2);
    assert(!revisit.homeRelapsed(2644, 19560, 1100, 1916, 103));
    assert(!revisit.homeRelapsed(3646, 19561, 1100, 1916, 103));
    assert(!revisit.homeRelapsed(3646, 19560, 1101, 1916, 103));
    for (auto beacon : {0, 1288, 3490, 3647})
        assert(!revisit.homeRelapsed(3646, 19560, 1100, beacon, 103));
    for (auto interval : {0, 155})
        assert(!revisit.homeRelapsed(3646, 19560, 1100, 1916, interval));
    assert(!revisit.homeRelapsed(4288, 19560, 1100, 1916, 103));
    auto smallBurst = revisit;
    smallBurst.peerAtReturn = 589;
    assert(!smallBurst.homeRelapsed(3646, 19560, 1100, 1916, 103));
    auto blocked = revisit;
    assert(blocked.homeRelapsed(3646, 19560, 1100, 1916, 103));
    blocked.observe(3646, true, 19560, 1100, 1916, 103);
    assert(!blocked.retryFull(owner, 3646, 19560, 1100, 1916, 103));
    assert(blocked.pending() && blocked.deadline == 4288);
    blocked.observe(3800, true, 19561, 1101, 3760, 103);
    assert(blocked.phase == MtkRxRescan::Restored);
    assert(revisit.homeRelapsed(3646, 19560, 1100, 1916, 103));
    revisit.observe(3646, true, 19560, 1100, 1916, 103);
    assert(revisit.retryFull(regranted, 3646, 19560, 1100, 1916, 103));
    assert(!revisit.homeOnly && revisit.attempts == 1 && !revisit.fromMainWatchdog);
    assert(!revisit.retryFull(regranted, 3647, 19560, 1100, 1916, 103));
    revisit.seq = 0;
    revisit.complete(255, 3650, true, 19561, 1101);
    assert(revisit.phase == MtkRxRescan::Scanning);
    revisit.complete(0, 16862, true, 59000, 51000);
    assert(revisit.proofWindows == 0 && revisit.phase == MtkRxRescan::Proving);
    revisit.observe(16900, true, 59001, 51001, 16890, 103);
    assert(revisit.phase == MtkRxRescan::Proving);
    revisit.observe(17900, true, 59002, 51002, 17890, 103);
    assert(revisit.phase == MtkRxRescan::Restored);

    // The SAE slot index is still set on the authorized station. An old M4
    // must not deny a scan, while a newly queued frame still gets airtime.
    assert(!MtkRxRescan::recentKeyTx(7, 300000, 324389));
    assert(MtkRxRescan::recentKeyTx(7, 300000, 300099));
    assert(!MtkRxRescan::recentKeyTx(7, 300000, 300100));
    assert(!MtkRxRescan::recentKeyTx(-1, 0, 0));
    assert(MtkRxRescan::recentKeyTx(7, UINT32_MAX - 20, 2));

    // The incident's final post-scan samples had MAIN at 49033 through
    // two TX / MCU advances. The prior scan itself is ineligible.
    mtk_rxwatch watch;
    mtk_rxwatch_init(&watch, 1, 3, 60000, true);
    assert(mtk_rxwatch_step(&watch, 240154, 49033, 4404, 5859, false) == MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&watch, 240700, 49033, 4405, 5859, true) == MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&watch, 241237, 49033, 4406, 5860, true) == MTK_RXW_IDLE);
    auto action = watch;
    assert(mtk_rxwatch_step(&action, 242489, 49033, 4407, 5861, true) == MTK_RXW_RELOAD);
    assert(watch.reloads == 0 && action.reloads == 1);

    MtkRxRescan recovery;
    assert(recovery.available(owner));
    recovery.begin(owner, &action, 242489, 41628, 9010);
    recovery.seq = 41;
    assert(!recovery.available(owner) && !recovery.available(later));
    recovery.complete(40, 243000, true, 41628, 9010);
    assert(recovery.phase == MtkRxRescan::Scanning);
    recovery.observe(243000, true, 41646, 9037);
    assert(recovery.phase == MtkRxRescan::Scanning);
    recovery.complete(41, 256200, true, 41646, 9037);
    assert(recovery.phase == MtkRxRescan::Proving);
    recovery.observe(256900, true, 42001, 9037);
    assert(recovery.proofWindows == 0);
    recovery.observe(257000, true, 42002, 9140);
    assert(recovery.proofWindows == 1);
    assert(recovery.phase == MtkRxRescan::Proving);
    recovery.observe(257100, true, 42003, 9322);
    assert(recovery.proofWindows == 2);
    assert(recovery.phase == MtkRxRescan::Restored);
    assert(!recovery.shouldReload(true, false, 42008, 9327) && watch.reloads == 0);
    assert(!recovery.restoredOn(owner));
    recovery.deferred = false;
    assert(recovery.restoredOn(owner));
    assert(!recovery.restoredOn(later) && !recovery.restoredOn(groupRekeyed));
    auto newGrant = owner;
    ++newGrant.grant;
    assert(!recovery.restoredOn(newGrant));
    assert(!recovery.available(owner) && recovery.available(later));

    MtkRxRescan missing;
    missing.begin(owner, &action, 242489, 41628, 9010);
    missing.seq = 41;
    missing.observe(262488, true, 41628, 9010);
    assert(missing.pending());
    missing.observe(262489, true, 41628, 9010);
    assert(missing.phase == MtkRxRescan::NoReceipt);
    assert(missing.shouldReload(true, false, 41628, 9010));
    assert(missing.reloadDecision.reloads == 1 && watch.reloads == 0);
    assert(!missing.shouldReload(true, false, 41630, 9012));
    assert(!missing.shouldReload(false, false, 41628, 9010));

    MtkRxRescan early;
    early.begin(owner, &action, 242489, 41628, 9010);
    early.seq = 40;
    early.observe(243000, true, 41631, 9013);
    early.observe(244000, true, 41650, 9030);
    early.complete(40, 256200, true, 41650, 9030);
    assert(early.phase == MtkRxRescan::Proving && early.proofWindows == 0);
    early.observe(259200, true, 41650, 9030);
    assert(early.phase == MtkRxRescan::NoRx);
    assert(!early.shouldReload(true, false, 41650, 9030));

    MtkRxRescan swapped;
    swapped.begin(owner, &action, 242489, 41628, 9010);
    swapped.seq = 41;
    swapped.observe(243000, false, 41628, 9010);
    swapped.complete(41, 256200, true, 41628, 9010);
    assert(swapped.phase == MtkRxRescan::OwnerChanged);
    assert(!swapped.shouldReload(false, false, 41628, 9010));

    MtkRxRescan noDelivery;
    noDelivery.begin(owner, &action, 242489, 41628, 9010);
    noDelivery.seq = 41;
    noDelivery.complete(41, 256200, true, 41628, 9010);
    noDelivery.observe(259200, true, 41628, 9010);
    assert(noDelivery.phase == MtkRxRescan::NoRx);
    assert(noDelivery.shouldReload(true, false, 41628, 9010));

    MtkRxRescan echoScan;
    echoScan.begin(owner, nullptr, 242489, 41628, 9010);
    echoScan.seq = 41;
    echoScan.complete(41, 256200, true, 41628, 9010);
    echoScan.observe(259200, true, 41628, 9010);
    assert(echoScan.phase == MtkRxRescan::NoRx);
    assert(!echoScan.shouldReload(true, false, 41628, 9010));

    uint8_t echo[28]{};
    echo[0] = 0x45;
    echo[3] = sizeof(echo);
    echo[9] = 1;
    echo[16] = 192;
    echo[20] = 8;
    assert(MtkRxRescan::ipv4EchoRequest(echo, sizeof(echo)));
    assert(!MtkRxRescan::ipv4EchoRequest(echo, sizeof(echo) - 1));
    echo[6] = 0x20;
    assert(!MtkRxRescan::ipv4EchoRequest(echo, sizeof(echo)));
    echo[6] = 0;
    echo[20] = 0;
    assert(!MtkRxRescan::ipv4EchoRequest(echo, sizeof(echo)));

    // Repeated echo demand can establish a stall even with a moving MAIN.
    // Loss of the RF3 owner, native traffic progress, and scans restart proof.
    using EchoWatch = MtkRxRescan::EchoWatch;
    EchoWatch echoWatch;
    assert(!echoWatch.observe(owner, {1000, 100, 100, 100, 100, 0}, true));
    assert(!echoWatch.observe(owner, {2000, 200, 190, 101, 200, 1}, true));
    const EchoWatch warmed = echoWatch;
    for (unsigned second = 3; second <= 9; ++second) {
        EchoWatch::Sample sample{second * 1000u, 200, 190, 100 + second, 200, second};
        assert(echoWatch.observe(owner, sample, true) == (second == 9));
    }

    echoWatch = warmed;
    for (unsigned second = 3; second <= 12; ++second) {
        assert(!echoWatch.observe(owner, {second * 1000u, 200, 190, 100 + second, 200, 1}, true));
    }
    echoWatch = warmed;
    for (unsigned second = 3; second <= 12; ++second) {
        assert(!echoWatch.observe(owner, {second * 1000u, 200, 190, 101, 200, second}, true));
    }
    echoWatch = warmed;
    for (unsigned second = 3; second <= 12; ++second) {
        assert(!echoWatch.observe(owner, {second * 1000u, 200, 190, 100 + second, 200 + second, second}, true));
    }
    echoWatch = warmed;
    for (unsigned second = 3; second <= 12; ++second) {
        assert(!echoWatch.observe(owner, {second * 1000u, 200 + second, 190, 100 + second, 200, second}, true));
    }
    echoWatch = warmed;
    for (unsigned second = 3; second <= 12; ++second) {
        assert(!echoWatch.observe(groupRekeyed, {second * 1000u, 200, 190, 100 + second, 200, second}, true));
    }
    echoWatch = warmed;
    for (unsigned second = 3; second <= 12; ++second) {
        assert(!echoWatch.observe(owner, {second * 1000u, 200, 190, 100 + second, 200, second}, second != 7));
    }

    // TCP-only reproduction. The AP and the interface delivered a burst,
    // then both TX completions and MCU events stayed flat until TCP timed out.
    // The old recording omitted the wide RX counter; vary it independently.
    const EchoWatch::Sample before{1660205, 292922, 0, 129666, 1483108, 0, 564168, 101};
    const EchoWatch::Sample burst{1662457, 293663, 741, 129794, 1486689, 0, 564397, 101};
    auto paused = burst;
    EchoWatch tcp;
    assert(tcp.observe(owner, before, true, true) == EchoWatch::None);
    assert(tcp.observe(owner, burst, true, true) == EchoWatch::None);
    const EchoWatch armed = tcp;
    for (uint64_t ms : {1663458ull, 1664459ull, 1665460ull}) {
        paused.ms = ms;
        assert(tcp.observe(owner, paused, true, true) ==
               (ms == 1665460 ? EchoWatch::ExpiredBulk : EchoWatch::None));
    }
    paused.ms += 1000;
    assert(tcp.observe(owner, paused, true, true) == EchoWatch::None);

    // A refreshed owner, an intervening scan, an ineligible interval, and
    // steady delivery each invalidate the old stall evidence.
    for (unsigned reason = 0; reason < 5; ++reason) {
        tcp = armed;
        paused = burst;
        for (unsigned tick = 1; tick <= 8; ++tick) {
            paused.ms += 1000;
            if (reason == 2 && tick == 2) ++paused.scanStart;
            if (reason == 4) ++paused.delivered;
            assert(tcp.observe(reason == 0 ? groupRekeyed : owner, paused, reason != 1 || tick != 2,
                               reason != 3) == EchoWatch::None);
        }
    }
    for (unsigned missing = 0; missing < 4; ++missing) {
        tcp = {};
        paused = burst;
        if (missing == 0) paused.wide = before.wide;
        if (missing == 1) paused.acked = before.acked;
        if (missing == 2) paused.mcu = before.mcu;
        if (missing == 3) paused.peer = before.peer;
        assert(!tcp.observe(owner, before, true, true));
        for (unsigned tick = 0; tick < 7; ++tick) {
            assert(tcp.observe(owner, paused, true, true) == EchoWatch::None);
            paused.ms += 1000;
        }
    }

    // Current-grant TCP-only trace. Data and regular 100-TU home beacons
    // stop together. TCP sends no ICMP and TX/MCU stay flat after this burst.
    EchoWatch beaconWatch;
    EchoWatch::Sample prior{881540, 300000, 299900, 65620, 1538630, 63, 296830, 101, 881500, 100, 6};
    auto connected = prior;
    connected.ms = 882544;
    connected.beaconMs = 882492;
    assert(!beaconWatch.observe(owner, prior, true));
    assert(!beaconWatch.observe(owner, connected, true));
    auto flow = connected;
    flow.ms = 883600;
    flow.peer += 1030;
    flow.wide += 1059;
    flow.delivered += 5151;
    flow.acked += 182;
    flow.mcu += 73;
    flow.beaconMs = 883000;
    assert(!beaconWatch.observe(owner, flow, true));
    const EchoWatch witnessed = beaconWatch;
    auto gap = flow;
    gap.ms += 1001;
    assert(beaconWatch.observe(owner, gap, true) == EchoWatch::BeaconLoss);
    gap.ms += 1001;
    assert(!beaconWatch.observe(owner, gap, true));

    // Quiet TCP with normal beacons, off-channel activity, rekey, changing
    // beacon interval, and a bulk-free idle link cannot authorize recovery.
    for (unsigned reason = 0; reason < 7; ++reason) {
        beaconWatch = witnessed;
        gap = flow;
        for (unsigned tick = 1; tick <= 8; ++tick) {
            gap.ms += 1001;
            if (reason == 0) gap.beaconMs = gap.ms - 20;
            if (reason == 1 && tick == 1) ++gap.survey;
            if (reason == 2 && tick == 1) ++gap.scanStart;
            if (reason == 3) gap.beaconTu = 200;
            if (reason == 5) gap.delivered += 2;
            assert(!beaconWatch.observe(reason == 4 ? groupRekeyed : owner, gap, reason != 6 || tick != 1));
        }
    }
    beaconWatch = {};
    assert(!beaconWatch.observe(owner, prior, true));
    assert(!beaconWatch.observe(owner, connected, true));
    gap = connected;
    for (unsigned tick = 0; tick < 8; ++tick) {
        gap.ms += 1000;
        assert(!beaconWatch.observe(owner, gap, true));
    }
    // A legitimate long beacon period requires twelve of its own intervals.
    beaconWatch = {};
    prior.beaconTu = connected.beaconTu = flow.beaconTu = 500;
    assert(!beaconWatch.observe(owner, prior, true));
    assert(!beaconWatch.observe(owner, connected, true));
    assert(!beaconWatch.observe(owner, flow, true));
    gap = flow;
    for (unsigned tick = 1; tick <= 6; ++tick) {
        gap.ms += 1001;
        assert(beaconWatch.observe(owner, gap, true) == (tick == 6 ? EchoWatch::BeaconLoss : EchoWatch::None));
    }

    // Replay the observed second collapse on grant 6. The 200-ms positions
    // inside the recorded one-second burst are interpolated. Its totals and
    // last home beacon are from the two consecutive hardware samples.
    EchoWatch renewed;
    EchoWatch::Sample grant{952458, 1088560, 1083593, 91932, 5448306, 53,
                            361499, 889152, 952410, 100, 4};
    assert(!renewed.observe(newGrant, grant, true));
    auto tx = grant;
    tx.ms += 200;
    tx.beaconMs = 952614;
    assert(!renewed.observe(newGrant, tx, true)); // WaitData, normal beacons
    tx.ms += 200;
    tx.beaconMs = 952819;
    tx.peer += 1075;
    tx.wide += 1075;
    tx.delivered += 5272;
    tx.acked += 418;
    tx.mcu += 138;
    assert(!renewed.observe(newGrant, tx, true));
    tx.ms += 200;
    tx.beaconMs = 953010;
    assert(!renewed.observe(newGrant, tx, true)); // One trailing beacon
    auto recoveryBurst = renewed;
    const auto stopped = tx;
    for (unsigned tick = 1; tick <= 6; ++tick) {
        tx.ms += 200;
        // Tick two is 600 ms after the last data and 448 ms after
        // the trailing beacon. Both high-volume thresholds have elapsed.
        assert(renewed.observe(newGrant, tx, true) ==
               (tick == 2 ? EchoWatch::HeavyBeaconLoss : EchoWatch::None));
    }
    for (unsigned reason = 0; reason < 4; ++reason) {
        renewed = recoveryBurst;
        tx = stopped;
        for (unsigned tick = 1; tick <= 15; ++tick) {
            tx.ms += 200;
            if (reason == 0) tx.beaconMs = tx.ms - 45;
            if (reason == 1 && tick == 1) ++tx.survey;
            assert(!renewed.observe(reason == 2 ? groupRekeyed : newGrant, tx, reason != 3 || tick != 1));
        }
    }

    // The 200-ms fast poll is armed only after a 1-s observation has proven
    // the original 64-frame bidirectional burst and a stable home-beacon
    // cadence. A 1-s-rate flow is therefore not starved by 200-ms buckets.
    EchoWatch scheduled;
    EchoWatch::Sample schedBefore{1000, 1000, 1000, 100, 100, 0,
                                  100, 1, 950, 100, 8};
    auto schedWarm = schedBefore;
    schedWarm.ms = 2000;
    schedWarm.beaconMs = 1950;
    assert(scheduled.observe(owner, schedBefore, true) == EchoWatch::None);
    assert(scheduled.observe(owner, schedWarm, true) == EchoWatch::None);
    assert(!scheduled.fastPollEligible(owner, true, true, true));
    auto schedBurst = schedWarm;
    schedBurst.ms = 2900;
    schedBurst.beaconMs = 2850;
    schedBurst.peer += 64;
    schedBurst.wide += 64;
    schedBurst.delivered += 64;
    schedBurst.acked += 4;
    schedBurst.mcu += 1;
    assert(scheduled.observe(owner, schedBurst, true) == EchoWatch::None);
    assert(scheduled.witnessedBurstAt == schedBurst.ms);
    assert(scheduled.fastPollEligible(owner, true, true, true));
    assert(!scheduled.fastPollEligible(owner, false, true, true));
    assert(!scheduled.fastPollEligible(owner, true, false, true)); // scan/ROC/key safety gate
    assert(!scheduled.fastPollEligible(owner, true, true, false)); // renewal transition
    assert(!scheduled.fastPollEligible(groupRekeyed, true, true, true));

    // The armed data+beacon-loss trace uses a 100-TU interval and a phase
    // where the last beacon is 50 ms old at the verified burst. Fast sampling
    // trips at 1.2 s; the unmodified 1-s cadence observes it at 2.0 s.
    auto fastSchedule = scheduled;
    auto slowSchedule = scheduled;
    auto fastSample = schedBurst;
    EchoWatch::Trigger fastTrigger = EchoWatch::None;
    for (unsigned i = 1; i <= 15; ++i) {
        fastSample.ms = 2900 + i * 200;
        fastSample.beaconMs = schedBurst.beaconMs;
        fastTrigger = fastSchedule.observe(owner, fastSample, true);
        if (fastTrigger != EchoWatch::None) break;
    }
    assert(fastTrigger == EchoWatch::BeaconLoss && fastSample.ms == 4100);

    auto slowSample = schedBurst;
    EchoWatch::Trigger slowTrigger = EchoWatch::None;
    for (unsigned i = 1; i <= 4; ++i) {
        slowSample.ms = 2900 + i * 1000;
        slowSample.beaconMs = schedBurst.beaconMs;
        slowTrigger = slowSchedule.observe(owner, slowSample, true);
        if (slowTrigger != EchoWatch::None) break;
    }
    assert(slowTrigger == EchoWatch::BeaconLoss && slowSample.ms == 4900);
    assert(slowSample.ms - fastSample.ms == 800);

    // High-volume traffic with 100-TU beacons can trip earlier. Require at
    // least 450 ms without peer data and four missed beacons on the live owner.
    auto heavyWatch = scheduled;
    auto heavy = schedBurst;
    heavy.ms += 200;
    heavy.beaconMs += 200;
    heavy.peer += 512;
    heavy.wide += 512;
    heavy.delivered += 512;
    heavy.acked += 4;
    ++heavy.mcu;
    assert(heavyWatch.observe(owner, heavy, true) == EchoWatch::None);
    assert(heavyWatch.heavyBurstAt == heavy.ms);
    auto earlyWatch = scheduled;
    auto earlyBurst = heavy;
    earlyBurst.beaconMs = earlyBurst.ms;
    assert(earlyWatch.observe(owner, earlyBurst, true, false, true, true) == EchoWatch::None);
    auto noMcu = earlyWatch;
    auto sparseMcu = earlyWatch;
    auto blockedEarly = earlyWatch;
    auto delivering = earlyWatch;
    auto earlyQuiet = earlyBurst;
    earlyQuiet.ms += 307;
    assert(!earlyWatch.liveLossSampleDue(earlyQuiet.ms));
    assert(earlyWatch.liveLossSampleDue(earlyQuiet.ms + 1));
    ++earlyQuiet.mcu;
    assert(earlyWatch.observe(owner, earlyQuiet, true, false, true, true) == EchoWatch::None);
    auto intermediate = earlyQuiet;
    intermediate.ms = earlyBurst.ms + 190;
    assert(sparseMcu.observe(owner, intermediate, true, false, true, true) == EchoWatch::None);
    ++earlyQuiet.ms;
    assert(sparseMcu.observe(owner, earlyQuiet, true, false, true, true) == EchoWatch::HeavyBeaconLoss);
    assert(sparseMcu.usedEarlyThreshold);
    ++earlyQuiet.mcu;
    assert(earlyWatch.observe(owner, earlyQuiet, true, false, true, true) == EchoWatch::HeavyBeaconLoss);
    assert(blockedEarly.observe(owner, earlyQuiet, true, false, true, false) == EchoWatch::None);
    auto stillDelivering = earlyQuiet;
    ++stillDelivering.delivered;
    assert(delivering.observe(owner, stillDelivering, true, false, true, true) == EchoWatch::None);
    earlyQuiet.mcu = earlyBurst.mcu;
    assert(noMcu.observe(owner, earlyQuiet, true, false, true, true) == EchoWatch::None);
    assert(!noMcu.mcuProgressDuringGap(earlyQuiet.ms));

    // Replay the relative timing of the second outage. At 320 ms of
    // silence, the station had missed 551 ms of beacons. Evaluate the
    // preceding eligible tick with synthetic counters and a 100 TU beacon.
    MtkRxRescan proof{};
    proof.begin(owner,nullptr,843341,5,5,true,true);
    proof.seq=114;
    proof.complete(114,843538,true,8,8,true);
    proof.observe(844453,true,900,900,844411,103);
    assert(!proof.recentHome(owner,844453));
    proof.observe(845456,true,1900,1900,845439,103);
    proof.deferred=false;
    assert(proof.recentHome(owner,849875));
    assert(!proof.recentHome(groupRekeyed,849875) && !proof.recentHome(owner,853539));
    auto full=proof; full.homeOnly=false; assert(!full.recentHome(owner,849875));
    EchoWatch recurrence{};
    EchoWatch::Sample onset{849261,1000,1000,20,1000,0,4,843342,849224,100,3};
    assert(recurrence.observe(owner,onset,true)==EchoWatch::None);
    auto advance=onset;
    advance.ms=849661;advance.beaconMs=849430;advance.mcu++;
    advance.delivered+=1000;advance.peer+=1000;advance.wide+=1000;advance.acked+=8;
    assert(recurrence.observe(owner,advance,true)==EchoWatch::None);
    assert(!recurrence.liveLossSampleDue(849860,true));
    assert(!recurrence.liveLossSampleDue(849875,false));
    assert(recurrence.liveLossSampleDue(849875,true));
    for (int i=0;i<11;++i) {
        auto trial=recurrence;
        auto gap=advance; gap.ms=849875; gap.mcu++;
        if (i==1) gap.mcu--;
        if (i==2) gap.beaconMs=gap.ms-5;
        if (i==3) ++gap.delivered;
        if (i==4) ++gap.peer;
        if (i==5) ++gap.scanStart;
        if (i==6) ++gap.survey;
        assert(trial.observe(i==7?later:owner,gap,i!=8,false,true,i!=9,i!=10)==
               (i==0 ? EchoWatch::HeavyBeaconLoss : EchoWatch::None));
    }
    auto trailingBeacon = heavyWatch;
    auto stalled = heavy;
    stalled.ms += 400;
    assert(heavyWatch.observe(owner, stalled, true) == EchoWatch::None);
    auto scanning = heavyWatch;
    auto stillReceiving = heavyWatch;
    auto expired = heavyWatch;
    stalled.ms = heavy.ms + 449;
    assert(heavyWatch.observe(owner, stalled, true) == EchoWatch::None);
    ++stalled.ms;
    assert(heavyWatch.observe(owner, stalled, true) == EchoWatch::HeavyBeaconLoss);
    assert(expired.observe(owner, stalled, true, true) == EchoWatch::None);
    auto changedChannel = stalled;
    ++changedChannel.scanStart;
    assert(scanning.observe(owner, changedChannel, true) == EchoWatch::None);
    auto receiving = stalled;
    receiving.beaconMs = receiving.ms - 25;
    ++receiving.delivered;
    ++receiving.peer;
    assert(stillReceiving.observe(owner, receiving, true) == EchoWatch::None);
    auto delayedBeacon = heavy;
    delayedBeacon.ms += 100;
    delayedBeacon.beaconMs = delayedBeacon.ms;
    assert(trailingBeacon.observe(owner, delayedBeacon, true) == EchoWatch::None);
    delayedBeacon.ms = heavy.ms + 509;
    assert(trailingBeacon.observe(owner, delayedBeacon, true) == EchoWatch::None);
    ++delayedBeacon.ms;
    assert(trailingBeacon.observe(owner, delayedBeacon, true) == EchoWatch::HeavyBeaconLoss);

    // When the previous renewal is still cooling down, qualify the home
    // cadence and live peer burst without consuming the recovery decision.
    auto coolingDown = scheduled;
    assert(coolingDown.observe(owner, heavy, false, false, true) == EchoWatch::None);
    auto quietDuringCooldown = heavy;
    quietDuringCooldown.ms += 600;
    assert(coolingDown.observe(owner, quietDuringCooldown, false, false, true) == EchoWatch::None);
    assert(coolingDown.heavyBurstAt == heavy.ms);
    auto changedDuringCooldown = coolingDown;
    quietDuringCooldown.ms += 200;
    assert(coolingDown.observe(owner, quietDuringCooldown, true) == EchoWatch::HeavyBeaconLoss);
    ++quietDuringCooldown.scanStart;
    assert(changedDuringCooldown.observe(owner, quietDuringCooldown, true) == EchoWatch::None);

    // A pending scan, owner change, renewal transition, or idle link cannot
    // turn on the fast path. Regular beacons without a qualifying burst also
    // keep it disarmed.
    EchoWatch idleFast;
    auto idle = schedBefore;
    assert(idleFast.observe(owner, idle, true) == EchoWatch::None);
    idle.ms += 1000;
    idle.beaconMs += 1000;
    assert(idleFast.observe(owner, idle, true) == EchoWatch::None);
    assert(!idleFast.fastPollEligible(owner, true, true, true));

    auto liveBeaconWatch = scheduled;
    auto liveBeacon = schedBurst;
    liveBeacon.ms += 200;
    liveBeacon.beaconMs = liveBeacon.ms - 20;
    assert(liveBeaconWatch.observe(owner, liveBeacon, true) == EchoWatch::None);
    assert(liveBeaconWatch.fastPollEligible(owner, true, true, true));
    liveBeacon.ms += 200;
    liveBeacon.beaconMs = liveBeacon.ms - 20;
    assert(liveBeaconWatch.observe(owner, liveBeacon, true) == EchoWatch::None);
    assert(!liveBeaconWatch.fastPollEligible(owner, true, true, true));

    // Under a slow flow, the fast poll is not entered before arming, so a
    // 65-frame/second burst still accumulates in the existing one-second
    // observation bucket and crosses the established 64-frame gate.
    EchoWatch lowRate;
    auto lowBefore = schedBefore;
    assert(lowRate.observe(owner, lowBefore, true) == EchoWatch::None);
    bool fastWasEligible = false;
    for (unsigned i = 1; i <= 4; ++i) {
        lowBefore.ms += 200;
        lowBefore.beaconMs += 200;
        lowBefore.peer += 13;
        lowBefore.wide += 13;
        lowBefore.delivered += 13;
        fastWasEligible = lowRate.fastPollEligible(owner, true, true, true);
        assert(!fastWasEligible);
    }
    assert(lowBefore.ms == 1800);
    lowBefore.ms = 2000;
    lowBefore.beaconMs = 1950;
    lowBefore.peer = schedWarm.peer + 65;
    lowBefore.wide = schedWarm.wide + 65;
    lowBefore.delivered = schedWarm.delivered + 65;
    lowBefore.acked = schedWarm.acked + 4;
    lowBefore.mcu = schedWarm.mcu + 1;
    assert(lowRate.observe(owner, lowBefore, true) == EchoWatch::None);
    assert(lowRate.fastPollEligible(owner, true, true, true));

    // Replay the un-interpolated 6-GHz grant-6 capture from
    // home-beacon-loss.19mfrek5/sustained/late-down/samples.jsonl. The two
    // consecutive observed samples include the actual +5,272 delivered RX
    // frames, +1,075 peer/EHT RX frames, +138 MCU releases, and final beacon
    // timestamp 953131 ms. This particular capture already crosses the
    // detector's one-second floor at the next regular poll, so fast sampling
    // does not claim an improvement for this phase.
    EchoWatch actualCapture;
    EchoWatch::Sample actualBefore{952458, 1088560, 1083593, 91932, 5448306, 53,
                                  18792, 889152, 952410, 100, 4};
    EchoWatch::Sample actualBurst{953460, 1089635, 1084668, 92070, 5453578, 53,
                                  18810, 889152, 953131, 100, 4};
    assert(actualCapture.observe(newGrant, actualBefore, true) == EchoWatch::None);
    assert(actualCapture.observe(newGrant, actualBurst, true) == EchoWatch::None);
    assert(actualCapture.fastPollEligible(newGrant, true, true, true));
    auto actualStopped = actualBurst;
    EchoWatch::Trigger actualTrigger = EchoWatch::None;
    for (unsigned i = 1; i <= 8; ++i) {
        actualStopped.ms = actualBurst.ms + i * 200;
        actualStopped.beaconMs = actualBurst.beaconMs;
        actualTrigger = actualCapture.observe(newGrant, actualStopped, true);
        if (actualTrigger != EchoWatch::None) break;
    }
    assert(actualTrigger == EchoWatch::BeaconLoss && actualStopped.ms == 954460);
    assert(actualStopped.ms - actualBurst.ms == 1000);

    // 13 frames per 200-ms window do not erase a previously proven burst or
    // reset the quiet baseline while real traffic continues. The fast poll
    // disarms only when advancing beacons prove the peer is alive but idle.
    auto lowRateFast = lowRate;
    auto lowContinues = lowBefore;
    for (unsigned i = 1; i <= 5; ++i) {
        lowContinues.ms = 2000 + i * 200;
        lowContinues.beaconMs = 1950 + i * 200;
        lowContinues.peer += 13;
        lowContinues.wide += 13;
        lowContinues.delivered += 13;
        assert(lowRateFast.observe(owner, lowContinues, true) == EchoWatch::None);
        assert(lowRateFast.fastPollEligible(owner, true, true, true));
    }

    mtk_rxwatch observeOnly;
    mtk_rxwatch_init(&observeOnly, 1, 3, 60000, false);
    assert(mtk_rxwatch_step(&observeOnly, 1, 100, 100, 100, true) == MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&observeOnly, 1001, 100, 101, 101, true) == MTK_RXW_IDLE);
    assert(mtk_rxwatch_step(&observeOnly, 2001, 100, 102, 102, true) == MTK_RXW_WOULD);
    assert(observeOnly.would == 1 && observeOnly.reloads == 0);
}
