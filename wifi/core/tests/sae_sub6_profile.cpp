// SPDX-License-Identifier: ISC
#include "../src/MtkSaeStation.hpp"
#include <cassert>

int main() {
    const uint8_t mixed[] = {
        48, 24, 1, 0, 0, 15, 172, 4, 1, 0,
        0, 15, 172, 4, 2, 0,
        0, 15, 172, 2,
        0, 15, 172, 8,
        0x80, 0,
        244, 1, 0x20,
    };
    const uint8_t pure[] = {
        48, 20, 1, 0, 0, 15, 172, 4, 1, 0,
        0, 15, 172, 4, 1, 0,
        0, 15, 172, 8,
        0xc0, 0,
        244, 1, 0x20,
    };
    const uint8_t noH2e[] = {
        48, 20, 1, 0, 0, 15, 172, 4, 1, 0,
        0, 15, 172, 4, 1, 0,
        0, 15, 172, 8,
        0xc0, 0,
        244, 1, 0,
    };
    const uint8_t noMfpc[] = {
        48, 20, 1, 0, 0, 15, 172, 4, 1, 0,
        0, 15, 172, 4, 1, 0,
        0, 15, 172, 8,
        0, 0,
        244, 1, 0x20,
    };

    assert(!mtkSaeSub6ProfileError(mixed, sizeof(mixed)));
    assert(!mtkSaeSub6ProfileError(pure, sizeof(pure)));
    assert(mtkSaeSub6ProfileError(noH2e, sizeof(noH2e)));
    assert(mtkSaeSub6ProfileError(noMfpc, sizeof(noMfpc)));
}
