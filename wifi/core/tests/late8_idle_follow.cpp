// SPDX-License-Identifier: ISC
// Replay idle112-803a/deploy/idle2/track.jsonl, n297, n301, n335..357.
// Production observer, decision and evidence helpers with synthetic counters,
// inter-snapshot ticks, and a model of the asynchronous command transitions.
// No firmware commands are issued. Define LATE7_BASELINE with late7 headers.
#include "MtkHomeRenew.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>

using Home = MtkHomeRenew;
using Visit = MtkRxRescan;
using Owner = Visit::Owner;
using Watch = Visit::EchoWatch;

static constexpr uint64_t issued = 1390790;
static constexpr uint64_t observed = 1390808;
static constexpr uint64_t restored = 1391122; // first observed Restored, actual transition may be earlier
static constexpr uint64_t heavy = 1400169, delivery = 1400383, beacon = 1400386;
static constexpr uint64_t loss = 1400922, ordinary = 1402973;
static constexpr uint64_t deadline = 1990791;

static Owner own(uint8_t g) {
    return Owner{MtkScanScope{3, 1, 97, 1, true}, g, 0, 2, g, 6};
}

static Visit oldVisit() {
    Visit v{};
    v.begin(own(87), nullptr, 538398, 1, 1, true, true);
    v.seq = 105;
    assert(v.returnedTo(own(88)));
    v.complete(105, 538596, true, 2, 2, true);
    v.observe(538800, true, 3, 3, 538750, 103);
    v.observe(539000, true, 4, 4, 538950, 103);
    v.deferred = false;
    assert(v.phase == Visit::Restored && !v.available(own(90)) && !v.restoredOn(own(90)));
    return v;
}

struct Counter {
    Watch w{};
    Watch::Sample s{};
    Watch::Trigger tick(uint8_t g, uint64_t ms, uint64_t b, unsigned n, bool start,
                        bool ack = true, bool scan = false) {
        s.ms = ms;
        s.beaconMs = b;
        s.beaconTu = 100;
        s.peer += n;
        s.delivered += n;
        s.wide += n;
        if (n && ack) s.acked += 8;
        ++s.mcu;
        if (scan) s.scanStart = ms;
        return w.observe(own(g), s, start, false, true);
    }
};

// First loss on the idle-renewed grant. Both versions must still allow it.
static Home grant90(const Visit &visit) {
    Home h{};
    h.phase = Home::WaitData;
    h.epoch = 89;
    h.sixOwner = own(89);
    h.trigger = Home::IdleLeaseExpiry;
    h.releaseEpoch = 88;
    h.attempts = h.grants = 4;
    h.restores = 3;
    h.received = {89, 89, 97, 1, 2, 111};
    h.beaconProofAfter = 1138800;
    assert(h.finishIdleRenewal(1138850, 1138840));
    Counter a;
    assert(a.tick(89, 1164860, 1164820, 0, false) == Watch::None);
    assert(a.tick(89, 1165080, 1165060, 600, false) == Watch::None);
    assert(h.noteIdleDataRestored(own(89), 1165190, a.w, true));
    // A fresh burst after a sample gap on the same grant.
    assert(a.tick(89, 1389800, 1389750, 0, false) == Watch::None);
    assert(a.tick(89, 1390037, 1389940, 600, false) == Watch::None);
    assert(a.tick(89, 1390250, 1390142, 128, true) == Watch::None);
    assert(a.tick(89, issued, 1390142, 0, true) == Watch::HeavyBeaconLoss);
    const auto p = h.planLoss(own(89), issued, visit, a.w, true, true, true, true);
    assert(p.idleRenew && !p.heavyRenew && !p.mayRenew && !p.mayScan);
    assert(h.allowBeaconSubmit(own(89), issued, visit, a.w, true, p.idleRenew));

    // Reconstruct the confirmed 89 -> 90 transition. Counters and grant
    // geometry agree with n301. Pre-89 release times are illustrative.
    for (uint64_t t : {300000ULL, 450000ULL, 500000ULL}) h.noteLiveRelease(own(87), t);
    h.noteLiveRelease(own(89), issued);
    h.previous = h.received;
    h.releaseEpoch = 89;
    h.beaconLossOwner = own(89);
    h.issuedAt = issued;
    h.trigger = Home::BeaconLoss;
    ++h.attempts;
    h.select(90);
    h.sixOwner = own(90);
    h.requested = {90, 90, 97, 1, 2, 111};
    h.phase = Home::WaitGrant;
#ifndef LATE7_BASELINE
    h.idleRegrantEpoch = p.idleRenew ? h.epoch : 0;
    assert(!h.idleFollowEvidence(own(90), issued, visit, a.w, true));
#endif
    assert(Home::classifyHeldHome(true, 4, 5, 0, 0, h.phase, 0, 0) == Home::HeldCommitted);
    ++h.grants;
    h.received = h.requested;
    h.phase = Home::WaitData;
    h.beaconProofAfter = observed;
#ifndef LATE7_BASELINE
    assert(!h.idleFollowEvidence(own(90), observed, visit, a.w, true));
#endif
    assert(h.beaconRecoveryProof(restored, 1390961));
    h.restoredAt = restored;
    h.phase = Home::Restored;
    ++h.restores;
    assert(h.attempts == 5 && h.grants == 5 && h.restores == 4 && !h.failures);
    assert(h.liveReleases == 4 && h.liveReleaseAvailable(own(90), loss));
    return h;
}

static Counter burst(unsigned n = 600, bool ack = true) {
    Counter a;
    assert(a.tick(90, 1399510, 1399500, 0, false) == Watch::None);
    assert(a.tick(90, 1399737, 1399668, n, false, ack) == Watch::None);
    assert(a.tick(90, heavy, 1400100, n, false, ack) == Watch::None);
    assert(a.tick(90, delivery, 1400283, 128, false, ack) == Watch::None);
    // A trailing beacon arrived 3 ms after delivery. Interpolate an
    // observer tick so that the next loss sample sees a stationary beacon.
    assert(a.tick(90, 1400598, beacon, 0, false) == Watch::None);
    assert(a.w.beaconCadenceAt == beacon && a.w.lastDeliveryAt == delivery);
    return a;
}

static void replay(const Home &h, const Visit &v, bool blockHeavy) {
    const Owner o = own(90);
    auto a = burst();
    assert(a.w.lastHeavyBurstAt == heavy && a.w.witnessedBurstAt == delivery);
    for (uint64_t now : std::initializer_list<uint64_t>{loss, 1402002, ordinary, 1404265, 1404912}) {
        const bool isHeavy = now - heavy <= Watch::heavyBurstAgeMs;
        const char *why = nullptr;
        assert(!h.canRepeatAfterHeavyBeaconLoss(o, now, &v, delivery, heavy, &why));
        assert(why && !std::strcmp(why, "cooldown"));
        assert(!h.canRepeat(o, now) && !v.available(o) && !v.restoredOn(o));
        Home::EarlyRenewGate gate{};
        gate.commandBlocked = blockHeavy && isHeavy;
        gate.grantAlive = now < deadline;
        gate.releaseEpochDiff = h.releaseEpoch != o.grant;
        gate.liveReleaseAvailable = h.liveReleaseAvailable(o, now);
        gate.renewalPreconditions = true;
#ifdef LATE7_BASELINE
        const bool follow = false;
#else
        const bool follow = h.idleFollowEvidence(o, now, v, a.w, gate.grantAlive);
        assert(follow);
#endif
        const bool start = Home::mayStartForGate(follow, true, follow,
                                                 !Home::canSubmitEarlyRenewal(gate));
        const auto event = a.tick(90, now, beacon, 0, start);
        if (!start) {
            assert(event == Watch::None && a.w.witnessedBurstAt == delivery);
#ifdef LATE7_BASELINE
            const auto denied = h.planLoss(o, now, v, a.w, true, isHeavy, true, true);
            assert(!denied.hasAction() && !std::strcmp(denied.reason, "cooldown"));
#endif
            continue;
        }
#ifndef LATE7_BASELINE
        assert(now == (blockHeavy ? ordinary : loss));
        assert(event == (blockHeavy ? Watch::BeaconLoss : Watch::HeavyBeaconLoss));
        assert(!a.w.witnessedBurstAt && !a.w.heavyBurstAt && a.w.lastHeavyBurstAt == heavy);
        const auto plan = h.planLoss(o, now, v, a.w, true, isHeavy, true, true);
        assert(plan.idleFollow && plan.hasAction());
        assert(!plan.idleRenew && !plan.mayScan && !plan.mayRenew && !plan.beaconRenew &&
               !plan.earlyRepeat && !plan.repeatedRenew && !plan.heavyRenew);
        assert(h.idleFollowEvidence(o, now, v, a.w, true));
        // The actual service dispatch uses RepeatedBeaconLoss, then clears
        // the marker on the attempt. Replay that state transition only.
        Home next = h;
        next.noteLiveRelease(o, now);
        next.releaseEpoch = 90;
        next.trigger = Home::RepeatedBeaconLoss;
        next.select(91);
        next.phase = Home::WaitGrant;
        assert(!next.idleRegrantEpoch && next.liveReleases == h.liveReleases + 1);
        assert(!next.idleFollowEvidence(o, now, v, a.w, true));
        // Observe consumed exactly one burst. No second trigger on this tick sequence.
        assert(a.tick(90, now + 100, beacon, 0, true) == Watch::None);
        std::printf("late8 grant 90 %s at %llu ms, idleFollow=1, evidence rechecked\n",
                    blockHeavy ? "ordinary" : "heavy", (unsigned long long)now);
        return;
#endif
    }
#ifndef LATE7_BASELINE
    assert(false && "missing targeted follow-up");
#else
    std::puts("late7 grant 90: cooldown, no eligible recovery through 1404912 ms");
#endif
}

#ifndef LATE7_BASELINE
static void guards(const Home &h, const Visit &v) {
    const Owner o = own(90);
    const Watch flow = burst().w;
    const auto allowed = [&](const Home &state, const Visit &visit, const Watch &f,
                             bool live = true) {
        const bool can = state.idleFollowEvidence(o, loss, visit, f, live);
        const auto p = state.planLoss(o, loss, visit, f, true, true, true, live);
        assert(p.idleFollow == can);
        return can;
    };
    assert(allowed(h, v, flow));
    assert(!allowed(h, v, flow, false));
    assert(!h.planLoss(o, loss, v, flow, false, true, true, true).idleFollow);
    assert(!h.planLoss(o, loss, v, flow, true, false, false, true).idleFollow);
    Home other = h;
    other.idleRegrantEpoch = 0; // identical successful BeaconLoss from the ordinary path
    assert(!allowed(other, v, flow));
    assert(!other.planLoss(o, loss, v, flow, true, true, true, true).hasAction());
    other.idleRegrantEpoch = 89;
    assert(!allowed(other, v, flow));
    for (auto reason : {Home::AfterScan, Home::LeaseExpiry, Home::IdleLeaseExpiry,
                        Home::AfterRenewal, Home::RepeatedBeaconLoss}) {
        other = h;
        other.trigger = reason;
        assert(!allowed(other, v, flow));
    }
    for (auto phase : {Home::Idle, Home::WaitGrant, Home::WaitData, Home::Failed}) {
        other = h;
        other.phase = phase;
        assert(!allowed(other, v, flow));
        if (other.waiting()) {
            other.fail();
            assert(!other.idleRegrantEpoch && other.phase == Home::Failed);
        }
    }
    other = h;
    ++other.epoch;
    assert(!allowed(other, v, flow));
    other = h;
    ++other.received.epoch;
    assert(!allowed(other, v, flow));
    other = h;
    ++other.received.token;
    assert(!allowed(other, v, flow));
    other = h;
    other.releaseEpoch = o.grant;
    assert(!allowed(other, v, flow));
    // A new token, join, firmware, key installation or channel cannot inherit evidence.
    for (unsigned i = 0; i != 6; ++i) {
        Owner changed = o;
        switch (i) {
        case 0: ++changed.token; break;
        case 1: ++changed.grant; break;
        case 2: ++changed.attempt; break;
        case 3: ++changed.firmware; break;
        case 4: ++changed.keyInstalls; break;
        default: changed.scope.channel = 5; break;
        }
        auto bad = flow;
        bad.owner = changed;
        assert(!allowed(h, v, bad));
        assert(!h.idleFollowEvidence(changed, loss, v, flow, true));
        other = h;
        other.sixOwner = changed;
        assert(!allowed(other, v, flow));
    }
    assert(!allowed(h, Visit{}, flow)); // ordinary scan available
    Visit scan = v;
    scan.deferred = true;
    assert(!allowed(h, scan, flow));
    scan = v;
    scan.owner = o;
    assert(scan.restoredOn(o) && !allowed(h, scan, flow));
    auto active = burst();
    assert(active.tick(90, loss, beacon, 0, false, true, true) == Watch::None);
    assert(!active.w.lastHeavyBurstAt && !allowed(h, v, active.w));
    for (const auto &light : {burst(64), burst(511), burst(600, false)}) {
        assert(!light.w.lastHeavyBurstAt && !allowed(h, v, light.w));
    }
    assert(allowed(h, v, burst(512).w));
    for (auto member : {&Watch::beaconCadenceAt, &Watch::lastHeavyBurstAt, &Watch::lastDeliveryAt}) {
        for (uint64_t stamp : std::initializer_list<uint64_t>{0, restored - 1, loss + 1}) {
            auto bad = flow;
            bad.*member = stamp;
            assert(!allowed(h, v, bad));
        }
    }
    auto bad = flow;
    bad.previousWitness = false;
    assert(!allowed(h, v, bad));
    bad = flow;
    bad.previous.ms = loss - Watch::sampleGapMs - 1;
    assert(!allowed(h, v, bad));
    bad = flow;
    bad.lastHeavyBurstAt = loss - Watch::expiredBulkAgeMs - 1;
    assert(!allowed(h, v, bad));

    // Move the whole restored-grant setup together to isolate each cooldown edge.
    for (uint64_t age : {4999ULL, 5000ULL, 19999ULL, 20000ULL, 20001ULL}) {
        other = h;
        other.restoredAt = loss - age;
        other.issuedAt = other.restoredAt - (restored - issued);
        other.beaconProofAfter = other.issuedAt + (observed - issued);
        const bool inWindow = age >= 5000 && age < 20000;
        assert(allowed(other, v, flow) == inWindow);
        const auto p = other.planLoss(o, loss, v, flow, true, true, true, true);
        assert(p.heavyRenew == (age >= 20000)); // original 20 s path still works
    }
    other = h;
    for (uint64_t age : {119999ULL, 60000ULL, 10000ULL})
        other.noteLiveRelease(o, loss - age);
    assert(!other.liveReleaseAvailable(o, loss));
    assert(!allowed(other, v, flow));
    assert(other.idleFollowEvidence(o, loss + 1, v, flow, true));
    std::puts("late8 source, identity, phase, scan, flow, 5/20 s and 3/120 s guards passed");
}
#endif

int main() {
    const auto v = oldVisit();
    const auto h = grant90(v);
    replay(h, v, false);
#ifndef LATE7_BASELINE
    replay(h, v, true);
    guards(h, v);
#endif
}
