// SPDX-License-Identifier: ISC
#include "MtkSixAssoc.hpp"
#include "MtkEhtObserve.hpp"
#include <cassert>

static MtkEhtPeer association(const MtkEhtPeer &ap, bool localFeedback, bool wide,
                              uint8_t *triggerPadding = nullptr) {
    const uint8_t rsn[] = {48,26,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,8,
                           0xc0,0,0,0,0,15,172,6,244,1,0x20};
    const uint8_t ssid[] = {'l','a','b'};
    uint8_t body[296]{};
    size_t len = mtkSixAssocBody(body, sizeof(body), ssid, sizeof(ssid), rsn, sizeof(rsn),
                                 wide, false, false, false, localFeedback, true, nullptr, &ap);
    assert(len > 4);
    if (triggerPadding) {
        MtkHeIes he{};
        mtkHeCapture(body + 4, len - 4, he);
        assert(he.capSeen && he.capLen >= 7);
        *triggerPadding = (he.capBody[1 + 1] >> 2) & 3;
    }
    return mtkEhtParsePeer(body + 4, len - 4, true);
}

int main() {
    MtkEhtPeer ap{};
    ap.capValid = ap.has160 = true;
    ap.phy[0] = 0xea;
    ap.phy[2] = 0xdb;
    uint8_t pad = 0;
    auto sta = association(ap, true, true, &pad);
    assert(sta.capValid && sta.has160 && sta.phy[0] == 0xc8 && sta.phy[1] == 0x0d);
    assert(pad == 2 && sta.phy[3] == 0x2a && sta.mcs80[2] == 0x22 && sta.mcs160[2] == 0x22);
    assert(sta.phy[4] == 0x10);
    const auto noLocalFeedback = association(ap, false, true, &pad);
    assert(pad == 0 && noLocalFeedback.phy[3] == 0);
    const auto narrow = association(ap, true, false, &pad);
    assert(pad == 0 && narrow.phy[3] == 0);
    assert(noLocalFeedback.phy[0] == 0x08 && noLocalFeedback.phy[4] == 0);
    assert(narrow.phy[0] == 0x08 && narrow.phy[4] == 0);
    ap.phy[2] = 0x08;
    assert(association(ap, true, true, &pad).phy[0] == 0x08 && pad == 0);
    ap.phy[2] = 0xdb;
    ap.phy[0] &= ~0x20;
    assert(association(ap, true, true, &pad).phy[0] == 0x08 && pad == 0);

    MtkEhtObserve counters;
    uint8_t descriptor[48]{};
    descriptor[32] = 0x80 | 13;  // two streams, MCS 13
    descriptor[33] = 0x08;       // transmitter used beamforming
    descriptor[40] = 3;          // 160 MHz
    descriptor[41] = 15 << 3;    // EHT
    for (int i = 0; i < 64; ++i) counters.peerRx(descriptor, sizeof(descriptor), 1u << 18);
    descriptor[32] = 0x80 | 7;
    descriptor[33] = 0;
    counters.peerRx(descriptor, sizeof(descriptor), 1u << 18);
    assert(counters.rx160 == 65 && counters.rx160TwoSampled == 2);
    assert(counters.rx160TwoBf == 1 && counters.rx160TwoMcs13 == 1);
    descriptor[40] = 2;
    counters.peerRx(descriptor, sizeof(descriptor), 1u << 18);
    assert(counters.rx80 == 1 && counters.rx160TwoSampled == 2);
}
