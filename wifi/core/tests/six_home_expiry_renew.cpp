#include <cassert>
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

int main() {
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
