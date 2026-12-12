#include <cassert>
#include "MtkBw.hpp"
#include "MtkHomeRenew.hpp"

int main() {
    uint8_t result[52] = {};
    result[36] = 1;
    result[44] = 0x27;
    assert(mtkRocResultOk(result, sizeof(result)));
    assert(!mtkRocResultOk(result, sizeof(result) - 1));
    const unsigned resultBytes[] = {36, 44, 45, 48, 49, 50, 51};
    for (unsigned byte : resultBytes) {
        result[byte] ^= 0x80;
        assert(!mtkRocResultOk(result, sizeof(result)));
        result[byte] ^= 0x80;
    }

    const MtkHomeGrantGeometry captured{8, 8, 97, 1, 2, 111};
    assert(!mtkJoinRocSco(97, captured.center, captured.width, 97, 4 | captured.sco));
    assert(mtkSixRocGeometryMatches(captured, 97, 3, 111));
    assert(!mtkSixRocGeometryMatches(captured, 97, 2, 103));
    assert(!mtkSixRocGeometryMatches(captured, 97, 3, 79));
    assert(!mtkSixRocGeometryMatches(captured, 101, 3, 111));
    assert(!mtkSixRocGeometryMatches(captured, 97, 4, 111));

    auto wrongSco = captured;
    wrongSco.sco = 3;
    assert(!mtkSixRocGeometryMatches(wrongSco, 97, 3, 111));
    assert(mtkSixRocGeometryMatches({1, 1, 101, 3, 2, 111}, 101, 3, 111));
    assert(mtkSixRocGeometryMatches({1, 1, 5, 0, 0, 5}, 5, 0, 0));
    assert(mtkSixRocGeometryMatches({1, 1, 5, 3, 0, 3}, 5, 1, 3));
    assert(mtkSixRocGeometryMatches({1, 1, 5, 3, 1, 7}, 5, 2, 7));
    assert(!mtkSixRocGeometryMatches({1, 1, 5, 0, 0, 5}, 5, 1, 3));

    MtkHomeRenew renew;
    renew.select(captured.epoch);
    assert(!renew.stalled(10000, 10, 11, 12));
    assert(!renew.stalled(12500, 10, 12, 13));
    assert(renew.stalled(15000, 10, 13, 14));
    assert(!renew.stalled(17500, 10, 14, 15));

    renew.select(captured.epoch + 1);
    assert(!renew.stalled(20000, 20, 21, 22));
    assert(!renew.stalled(22500, 20, 21, 23));
    assert(!renew.stalled(25000, 20, 22, 24));
    assert(!renew.stalled(27500, 21, 23, 25));

    const MtkRxRescan::Owner owner{{4, 5, 97, 1, true}, 8, 0, 3, 8, 4};
    renew.sixOwner = owner;
    renew.phase = MtkHomeRenew::Restored;
    renew.restoredAt = 28000;
    renew.noteLiveRelease(owner, 26000);
    assert(!renew.canRepeat(owner, 57999));
    assert(renew.canRepeat(owner, 58000));
    auto other = owner;
    ++other.keyInstalls;
    assert(!renew.canRepeat(other, 58000));
    other = owner;
    ++other.token;
    assert(!renew.canRepeat(other, 58000));
    // Sample early only after a matching grant, including the interval before
    // the first verified peer IP frame. Rekey, a stale token or timeout ends it.
    renew.issuedAt = 26000;
    renew.received = captured;
    assert(renew.earlyRxWindow(owner, 26000));
    assert(renew.earlyRxWindow(owner, 37999));
    assert(!renew.earlyRxWindow(owner, 25999));
    assert(!renew.earlyRxWindow(owner, 38000));
    assert(!renew.earlyRxWindow(other, 27000));
    other = owner;
    ++other.keyInstalls;
    assert(!renew.earlyRxWindow(other, 27000));
    renew.phase = MtkHomeRenew::WaitData;
    assert(renew.earlyRxWindow(owner, 27000));
    renew.phase = MtkHomeRenew::WaitGrant;
    assert(!renew.earlyRxWindow(owner, 27000));
    renew.phase = MtkHomeRenew::Restored;
    ++renew.received.token;
    assert(!renew.earlyRxWindow(owner, 27000));
    renew.noteLiveRelease(owner, 44000);
    renew.noteLiveRelease(owner, 59000);
    assert(!renew.canRepeat(owner, 60000));

    MtkHomeRenew beacon;
    assert(!beacon.canRestoreOnBeaconLoss({}));
    assert(beacon.canRestoreOnBeaconLoss(owner));
    assert(beacon.beaconRecoveryProof(12000, 0));
    beacon.beaconLossOwner = owner;
    auto newGrant = owner;
    ++newGrant.grant;
    ++newGrant.token;
    assert(!beacon.canRestoreOnBeaconLoss(newGrant));
    auto rekey = newGrant;
    ++rekey.keyInstalls;
    assert(!beacon.canRestoreOnBeaconLoss(rekey));
    auto rejoin = owner;
    ++rejoin.attempt;
    assert(beacon.canRestoreOnBeaconLoss(rejoin));

    beacon.trigger = MtkHomeRenew::BeaconLoss;
    assert(!beacon.beaconRecoveryProof(12000, 11999));
    beacon.beaconProofAfter = 11900;
    assert(!beacon.beaconRecoveryProof(12000, 11900));
    assert(!beacon.beaconRecoveryProof(12000, 12001));
    assert(beacon.beaconRecoveryProof(12000, 11901));
    assert(!beacon.needsBeaconFallback(owner, 0));
    beacon.phase = MtkHomeRenew::WaitGrant;
    beacon.fail(4, 33);
    assert(beacon.needsBeaconFallback(owner, 33));
    assert(!beacon.needsBeaconFallback(rejoin, 33));
    assert(!beacon.needsBeaconFallback(owner, 34));
    beacon.sixOwner = newGrant;
    assert(beacon.needsBeaconFallback(newGrant, 33));
    assert(!beacon.needsBeaconFallback(owner, 33));
    assert(!beacon.needsBeaconFallback(rekey, 33));
}
