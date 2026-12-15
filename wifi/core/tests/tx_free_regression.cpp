// SPDX-License-Identifier: ISC
// Offline regression check for the 2.4 GHz TX_FREE accounting (MtkLinkTx.hpp).
// Compile against the tree under test with -Isrc:
//   clang++ -std=c++17 -Wall -Wextra -Werror -pedantic -Isrc tx_free_regression.cpp -o tx_free_regression
#include "MtkLinkTx.hpp"
#include <cstdio>

static unsigned checks = 0;
#define CHECK(cond)                                                        \
    do {                                                                   \
        ++checks;                                                          \
        if (!(cond)) {                                                     \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            return 1;                                                      \
        }                                                                  \
    } while (0)

// Same header encoding the driver decodes in MtkNet.cpp txFree():
// bit 30 = status header, bits 29:28 = raw status, bits 27:24 = tries.
static uint32_t statusWord(unsigned status, unsigned tries) {
    return (1u << 30) | ((status & 3u) << 28) | ((tries & 15u) << 24);
}

static bool noStatus(const MtkLinkTx<8> &tx) {
    return !tx.statuses[0] && !tx.statuses[1] && !tx.statuses[2] && !tx.statuses[3];
}

static bool noFailedBins(const MtkLinkTx<8> &tx) {
    for (uint32_t n : tx.failedCount)
        if (n) return false;
    return true;
}

static bool noEligible(const MtkLinkTx<8> &tx) {
    for (bool s : tx.eligible)
        if (s) return false;
    return true;
}

int main() {
    // 1. Ineligible frames never reach statuses[].
    //    MtkNet.cpp:289 folds txClass==0 && ftype==2 (management excluded) &&
    //    portOpen && linkUp && ... into eligible[slot]; MtkLinkTx only sees the flag.
    {
        MtkLinkTx<8> tx;
        tx.eligible[0] = false;                       // management frame / port closed / link down
        MtkLinkTxGroup mgmt;
        mgmt.pair(true);
        mgmt.header(false);
        mgmt.observe(statusWord(1, 3));
        tx.observeTwo(0, mgmt);
        CHECK(noStatus(tx));
        CHECK(tx.sentTries == 0 && tx.frames == 0 && tx.failures == 0 && noFailedBins(tx));
        tx.released(0, mgmt);
        CHECK(tx.frames == 0 && tx.failures == 0);
        CHECK(!tx.eligible[0]);

        // Wrong slot (management/no-slot index) is rejected by observeTwo's bounds check.
        tx.eligible[2] = true;
        MtkLinkTxGroup wrong;
        wrong.pair(true);
        wrong.header(false);
        wrong.observe(statusWord(0, 1));
        tx.observeTwo(8, wrong);
        tx.observeTwo(100, wrong);
        CHECK(noStatus(tx) && tx.sentTries == 0 && tx.frames == 0 && tx.failures == 0);

        // Positive control: the same group on an eligible slot does count.
        tx.observeTwo(2, wrong);
        CHECK(tx.statuses[0] == 1 && tx.sentTries == 1);
        tx.released(2, wrong);
        CHECK(tx.frames == 1 && tx.failures == 0);
        std::printf("PASS ineligible_gate\n");
    }

    // 2. A non-peer status group never reaches statuses[] / failedCount[] / frames.
    {
        MtkLinkTx<8> tx;
        tx.eligible[0] = true;
        MtkLinkTxGroup other;
        other.pair(false);
        other.header(true);
        other.observe(statusWord(1, 7));
        CHECK(!other.peer && !other.pending);
        tx.observeTwo(0, other);
        CHECK(noStatus(tx) && tx.sentTries == 0 && noFailedBins(tx));
        tx.released(0, other);
        CHECK(tx.frames == 0 && tx.failures == 0 && !tx.eligible[0]);

        // pair(false) after a peer header clears pending before the token is seen.
        tx.eligible[1] = true;
        MtkLinkTxGroup cleared;
        cleared.pair(true);
        cleared.header(true);
        cleared.observe(statusWord(1, 7));
        cleared.pair(false);
        CHECK(!cleared.pending);
        tx.observeTwo(1, cleared);
        tx.released(1, cleared);
        CHECK(noStatus(tx) && tx.sentTries == 0 && tx.frames == 0 && tx.failures == 0 && noFailedBins(tx));

        // Explicit !peer gate even if a caller holds pending=true (not produced by pair/header).
        tx.eligible[2] = true;
        MtkLinkTxGroup forced;
        forced.pair(true);
        forced.header(true);
        forced.observe(statusWord(2, 9));
        forced.pair(false);
        forced.pending = true;
        tx.observeTwo(2, forced); // explicit !group.peer gate in observeTwo
        CHECK(noStatus(tx) && tx.sentTries == 0 && tx.frames == 0 && tx.failures == 0 && noFailedBins(tx));

        // Positive control after the pair/header sequence.
        tx.eligible[0] = true;
        MtkLinkTxGroup peer;
        peer.pair(true);
        peer.header(true);
        peer.observe(statusWord(2, 9));
        tx.observeTwo(0, peer);
        CHECK(tx.statuses[2] == 1 && tx.sentTries == 9 && tx.failedCount[9] == 1);
        tx.released(0, peer);
        CHECK(tx.frames == 1 && tx.failures == 1);
        std::printf("PASS non_peer_gate\n");
    }

    // 3. A status observed for an eligible slot, then the slot released, keeps
    //    statuses[]/sentTries/failedCount[] and frames/failures consistent.
    {
        MtkLinkTx<8> tx;
        MtkLinkTxGroup g;

        tx.eligible[0] = true;
        g.pair(true);
        g.header(false);
        g.observe(statusWord(0, 3));
        tx.observeTwo(0, g);
        CHECK(tx.statuses[0] == 1 && tx.sentTries == 3);
        CHECK(!noStatus(tx) && noFailedBins(tx));
        CHECK(tx.frames == 0 && tx.failures == 0);   // observation alone is not a release
        tx.released(0, g);
        CHECK(tx.frames == 1 && tx.failures == 0);
        CHECK(tx.statuses[0] == 1 && tx.sentTries == 3); // release does not double-count
        CHECK(!g.pending && !tx.eligible[0]);

        // Failed status is counted both in statuses[] and in frames/failures.
        tx.eligible[1] = true;
        g.pair(true);
        g.header(true);
        g.observe(statusWord(1, 7));
        tx.observeTwo(1, g);
        tx.released(1, g);
        CHECK(tx.statuses[1] == 1 && tx.sentTries == 10 && tx.failedCount[7] == 1);
        CHECK(tx.frames == 2 && tx.failures == 1);

        // A second release of the same (now cleared) group must not count again.
        tx.eligible[1] = true;
        tx.released(1, g);
        CHECK(tx.frames == 2 && tx.failures == 1);
        CHECK(tx.statuses[1] == 1 && tx.sentTries == 10 && tx.failedCount[7] == 1);
        CHECK(!tx.eligible[1]);

        // Remaining status values and failed bins.
        for (unsigned st = 2; st <= 3; ++st) {
            unsigned tries = st == 2 ? 0 : 15;
            tx.eligible[st] = true;
            g.pair(true);
            g.header(true);
            g.observe(statusWord(st, tries));
            tx.observeTwo(st, g);
            tx.released(st, g);
        }
        CHECK(tx.statuses[2] == 1 && tx.statuses[3] == 1);
        CHECK(tx.failedCount[0] == 1 && tx.failedCount[15] == 1);
        CHECK(tx.frames == 4 && tx.failures == 3 && tx.sentTries == 25);
        CHECK(tx.failures <= tx.frames);
        CHECK(!tx.eligible[0] && !tx.eligible[1] && !tx.eligible[2] && !tx.eligible[3]);
        // In this 2.4 GHz path every failed group was observed, so bins match failures.
        uint32_t binSum = 0;
        for (uint32_t n : tx.failedCount) binSum += n;
        CHECK(binSum == tx.failures);
        std::printf("PASS observed_then_released\n");
    }

    // 3b. One TX_FREE status describes one group of aggregated MSDUs: several
    //     eligible slots released under one header count once.
    {
        MtkLinkTx<8> tx;
        MtkLinkTxGroup g;
        g.pair(true);
        g.header(true);
        g.observe(statusWord(1, 15));
        for (unsigned slot = 1; slot <= 3; ++slot) {
            tx.eligible[slot] = true;
            tx.observeTwo(slot, g);
            tx.released(slot, g);
        }
        CHECK(tx.statuses[1] == 1 && tx.sentTries == 15 && tx.failedCount[15] == 1);
        CHECK(tx.frames == 1 && tx.failures == 1);
        CHECK(!tx.eligible[1] && !tx.eligible[2] && !tx.eligible[3]);
        std::printf("PASS group_counts_once\n");
    }

    // 3c. Non-2.4 GHz / non-observe path: frames/failures still account the
    //     released group; the 2.4 GHz status distribution is untouched.
    {
        MtkLinkTx<8> tx;
        MtkLinkTxGroup g;
        g.pair(true);
        g.header(true);
        g.observe(statusWord(1, 4));
        tx.eligible[0] = true;
        // observeTwo is gated by tgtRfBand==MTK_RF_2G in MtkNet.cpp:431, released is not.
        tx.released(0, g);
        CHECK(noStatus(tx) && tx.sentTries == 0 && noFailedBins(tx));
        CHECK(tx.frames == 1 && tx.failures == 1);
        std::printf("PASS non_2g_status_gate\n");
    }

    // 4. authorize() resets every counter and eligibility; nothing stale survives
    //    a re-association.
    {
        MtkLinkTx<8> tx;
        for (unsigned slot = 0; slot < 4; ++slot) {
            MtkLinkTxGroup g;
            g.pair(true);
            g.header(slot != 0);
            g.observe(statusWord(slot, slot + 1));
            tx.eligible[slot] = true;
            tx.observeTwo(slot, g);
            tx.released(slot, g);
        }
        tx.eligible[5] = true; // in flight when the association is torn down
        CHECK(tx.frames == 4 && tx.failures == 3 && tx.sentTries == 10);
        CHECK(tx.statuses[0] == 1 && tx.statuses[1] == 1);
        CHECK(tx.statuses[2] == 1 && tx.statuses[3] == 1);
        CHECK(tx.failedCount[2] == 1 && tx.failedCount[3] == 1);
        CHECK(tx.failedCount[4] == 1 && tx.failedCount[0] == 0);
        CHECK(tx.failedCount[1] == 0);

        MtkLinkTxGroup stale;
        stale.pair(true);
        stale.header(true);
        stale.observe(statusWord(1, 9));

        tx.authorize();
        CHECK(tx.frames == 0 && tx.failures == 0 && tx.sentTries == 0);
        CHECK(noStatus(tx));
        CHECK(noFailedBins(tx));
        CHECK(noEligible(tx));

        // A group still holding pending=true cannot revive any counter.
        tx.observeTwo(0, stale);
        tx.released(0, stale);
        CHECK(tx.frames == 0 && tx.failures == 0 && tx.sentTries == 0);
        CHECK(noStatus(tx) && noFailedBins(tx));

        // A fresh association starts from zero and counts normally.
        tx.eligible[0] = true;
        MtkLinkTxGroup fresh;
        fresh.pair(true);
        fresh.header(false);
        fresh.observe(statusWord(0, 2));
        tx.observeTwo(0, fresh);
        tx.released(0, fresh);
        CHECK(tx.statuses[0] == 1 && tx.statuses[1] == 0);
        CHECK(tx.sentTries == 2 && tx.frames == 1 && tx.failures == 0);

        tx.authorize();
        tx.authorize();
        CHECK(tx.frames == 0 && tx.failures == 0 && tx.sentTries == 0);
        CHECK(noStatus(tx) && noFailedBins(tx) && noEligible(tx));
        std::printf("PASS authorize_reset\n");
    }

    // 5. Adjacent path in the same header used by the 2.4 GHz width reporting:
    //    a 2.4 GHz link never widens above its HT operation; other bands are not
    //    interpreted by this helper.
    {
        for (unsigned observed = 0; observed < 256; ++observed) {
            CHECK(mtkTwoObservedWidth(true, 0, uint8_t(observed)) == 0);
            CHECK(mtkTwoObservedWidth(true, 1, uint8_t(observed)) == unsigned(observed != 0));
            CHECK(mtkTwoObservedWidth(false, 0, uint8_t(observed)) == 0);
            CHECK(mtkTwoObservedWidth(false, 1, uint8_t(observed)) == 0);
            CHECK(mtkTwoObservedWidth(true, 2, uint8_t(observed)) == 0);
            CHECK(mtkTwoObservedWidth(true, 3, uint8_t(observed)) == 0);
        }
        CHECK(mtkTwoObservedWidth(true, 1, 1) == 1);
        std::printf("PASS two_ghz_width_guard\n");
    }

    std::printf("PASS tx_free_regression (%u checks)\n", checks);
    return 0;
}
