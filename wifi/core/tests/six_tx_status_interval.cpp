// SPDX-License-Identifier: ISC
#include "MtkTxAmsduGrant.hpp"
#include <cassert>

int main() {
    MtkTxAmsduGrant grant{};
    grant.association(true);
    uint8_t event[48 + 36]{};
    event[36] = 0x2c;
    event[38] = 6;
    uint8_t *add = event + 48;
    add[0] = 2;    // TX_ADDBA
    add[2] = 36;
    add[4] = 1;    // peer WCID
    add[6] = 64;   // BA window
    add[8] = 16;   // starting sequence
    add[11] = 1;   // TID 0 enabled
    grant.observe(event, sizeof(event), sizeof(event), 1);
    assert(grant.tid0 && grant.statusDue(100));
    for (unsigned now = 101; now != 350; ++now) assert(!grant.statusDue(now));
    assert(grant.statusDue(350) && grant.statusDue(1100));
    assert(grant.statusRequests == 3 && grant.statusSkipped == 249);
    uint8_t revoked[sizeof(event)];
    memcpy(revoked, event, sizeof(event));
    revoked[48 + 11] = 0;
    grant.observe(revoked, sizeof(revoked), sizeof(revoked), 1);
    assert(!grant.tid0 && !grant.lastStatusMs);
    grant.observe(event, sizeof(event), sizeof(event), 1);
    assert(grant.tid0 && grant.statusDue(1101));
    grant.association(false);
    assert(!grant.armed && !grant.tid0 && !grant.lastStatusMs && !grant.statusRequests && !grant.statusSkipped);
}
