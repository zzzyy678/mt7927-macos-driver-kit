// SPDX-License-Identifier: ISC
#include "MtkAssociatedBeacon.hpp"
#include <cassert>

int main() {
    const uint8_t peer[] = {2, 1, 2, 3, 4, 5};
    const uint8_t other[] = {2, 1, 2, 3, 4, 6};
    uint8_t frame[44] = {0x80};
    memset(frame + 4, 0xff, 6);
    memcpy(frame + 10, peer, 6);
    memcpy(frame + 16, peer, 6);
    frame[24] = 0x7e; // TSF from the radio is preserved.
    frame[32] = 100;
    frame[37] = 3;
    memcpy(frame + 38, "lab", 3);
    const uint8_t rates[] = {1, 1, 0x82};
    memcpy(frame + 41, rates, sizeof(rates));

    MtkAssociatedBeacon beacon;
    uint8_t reply[MTK_BEACON_INFO_SIZE + 2];
    memset(reply, 0xcc, sizeof(reply));
    auto *out = reply + 1;
    assert(!beacon.copy(out, 97, 3, 1000, 7, peer));
    assert(out[0] == 0xcc);
    assert(beacon.note(frame, sizeof(frame), 97, 3, 1000, 7, peer));
    assert(beacon.lastOn(97, 3, 1001, 7, peer) == 1000);
    assert(!beacon.lastOn(97, 2, 1001, 7, peer));
    assert(!beacon.lastOn(97, 3, 1001, 8, peer));
    assert(!beacon.lastOn(97, 3, 1001, 7, other));
    assert(!beacon.lastOn(97, 3, 6000, 7, peer));
    assert(!beacon.copy(out, 97, 3, 999, 7, peer));
    assert(!beacon.copy(out, 97, 3, 6000, 7, peer));
    assert(!beacon.copy(out, 97, 3, 1001, 8, peer));
    assert(!beacon.copy(out, 97, 3, 1001, 7, other));
    assert(!beacon.copy(out, 97, 2, 1001, 7, peer));
    assert(!beacon.copy(out, 93, 3, 1001, 7, peer));
    assert(beacon.copy(out, 97, 3, 5999, 7, peer));
    uint32_t length;
    memcpy(&length, out, sizeof(length));
    assert(length == sizeof(frame));
    assert(memcmp(out + 4, frame, length) == 0);
    assert(out[0x28] == 0 && out[0x29] == 3 && memcmp(out + 0x2a, "lab", 3) == 0);
    assert(out[0x1c] == 0x7e);
    for (unsigned i = 4 + length; i < MTK_BEACON_INFO_SIZE; ++i) assert(!out[i]);
    assert(reply[0] == 0xcc && reply[sizeof(reply) - 1] == 0xcc);

    frame[0] = 0x50;
    assert(!beacon.note(frame, sizeof(frame), 97, 3, 2000, 7, peer));
    frame[0] = 0x80;
    assert(!beacon.note(frame, sizeof(frame), 97, 3, 2000, 7, other));
    assert(!beacon.note(frame, sizeof(frame) - 1, 97, 3, 2000, 7, peer));
    assert(!beacon.note(frame, MTK_BEACON_MPDU_CAPACITY + 1, 97, 3, 2000, 7, peer));
    frame[41] = 0; // Duplicate SSID.
    assert(!beacon.note(frame, sizeof(frame), 97, 3, 2000, 7, peer));
    assert(beacon.copy(out, 97, 3, 2001, 7, peer));
    assert(out[0x29] == 3);

    frame[37] = 0;
    assert(beacon.note(frame, 38, 97, 3, 2002, 7, peer));
    assert(beacon.copy(out, 97, 3, 2003, 7, peer));
    assert(out[0] == 38 && out[0x28] == 0 && out[0x29] == 0);
    frame[37] = 3;
    memset(frame + 38, 0, 3);
    assert(beacon.note(frame, 41, 97, 3, 2004, 7, peer));
    assert(beacon.copy(out, 97, 3, 2005, 7, peer));
    assert(out[0x29] == 3 && !out[0x2a] && !out[0x2b] && !out[0x2c]);
}
