// SPDX-License-Identifier: ISC
#include "../src/MtkLinkTx.hpp"
#include <cassert>

int main() {
    MtkLinkTx<8> tx{};
    MtkLinkTxGroup group{};
    for (unsigned tick = 0; tick != 1061; ++tick)
        assert(tx.frames == 0 && tx.failures == 0);

    // A status without an AP pair and a pair without a status have no owner.
    tx.eligible[0] = true;
    group.header(true);
    tx.released(0, group);
    group.pair(true);
    tx.eligible[0] = true;
    tx.released(0, group);
    assert(tx.frames == 0 && tx.failures == 0);

    // One error status for three MSDUs, followed by a successful MPDU.
    group.header(true);
    for (unsigned slot = 1; slot <= 3; ++slot) {
        tx.eligible[slot] = true;
        tx.released(slot, group);
    }
    group.header(false);
    tx.eligible[4] = true;
    tx.released(4, group);
    assert(tx.frames == 2 && tx.failures == 1);

    // Other WCIDs and ambiguous/reused tokens cannot advance the counts.
    group.pair(false);
    group.header(true);
    tx.eligible[0] = true;
    tx.released(0, group);
    group.pair(true);
    group.header(true);
    tx.released(0, group);
    assert(tx.frames == 2 && tx.failures == 1);

    // A late receipt after rejoining even the same AP belongs to the old port.
    tx.eligible[5] = true;
    tx.authorize();
    tx.released(5, group);
    assert(tx.frames == 0 && tx.failures == 0);
    group.header(false);
    tx.eligible[5] = true;
    tx.released(5, group);
    assert(tx.frames == 1 && tx.failures == 0);
}
