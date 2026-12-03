// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// Return the first complete SSID element. Empty and all-zero values are
// hidden-name encodings. Other octets, including embedded NUL, are significant.
static inline uint8_t mtkScanSsid(const uint8_t *ies, unsigned length, uint8_t *out) {
    unsigned pos = 0;
    while (length - pos >= 2) {
        const unsigned size = ies[pos+1];
        if (size > length-pos-2) return 0;
        if (ies[pos] == 0) {
            if (size > 32) return 0;
            for (unsigned i = 0; i < size; ++i) {
                if (ies[pos+2+i]) {
                    memcpy(out, ies+pos+2, size);
                    return (uint8_t)size;
                }
            }
            return 0;
        }
        pos += 2+size;
    }
    return 0;
}
