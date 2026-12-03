// SPDX-License-Identifier: ISC
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mtkNativeOwe {
enum class Request { unrelated, owe, invalid };

inline bool oweRsn(const uint8_t *ie, size_t size) {
    // The WCL override contains a single complete IE including its id and size.
    if (size < 20 || size > 257 || ie[0] != 48 || size != size_t(ie[1]) + 2 ||
        ie[2] != 1 || ie[3] != 0) return false;
    const unsigned count = ie[8] | unsigned(ie[9]) << 8;
    const size_t akm = 10 + size_t(count) * 4;
    const uint8_t owe[] = {1, 0, 0x00, 0x0f, 0xac, 18};
    return count && akm + sizeof(owe) <= size && !memcmp(ie + akm, owe, sizeof(owe));
}

inline Request classify(uint32_t lower, uint32_t upper, uint32_t extended, uint32_t keyLength,
                        const uint8_t *ie, size_t size) {
    // BCM performJoin tests the extension word at +0x18 for value 1 before
    // programming OWE. Some WCL requests identify OWE in the selected RSN IE.
    const bool rsn = oweRsn(ie, size);
    if (extended != 1 && !rsn)
        return (size && !upper) ? Request::invalid : Request::unrelated;
    if (lower != 1 || upper || keyLength || (extended != 0 && extended != 1) || (size && !rsn))
        return Request::invalid;
    return Request::owe;
}
}
