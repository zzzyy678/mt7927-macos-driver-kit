// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

struct MtkFwLog {
    static constexpr unsigned generalLimit = 8;
    struct Signature {
        const char *marker;
        const char *property;
    };
    inline static constexpr Signature signatures[] = {
        {"AGC[ib:ad:wb]", "MtkFwLogPhyAGC"},
        {"IRsI[", "MtkFwLogPhyIRsI"},
        {"IPI_HIST0[", "MtkFwLogPhyIPI0"},
        {"IPI_HIST6[", "MtkFwLogPhyIPI6"},
    };
    static constexpr unsigned signatureCount = sizeof(signatures) / sizeof(signatures[0]);
    static constexpr unsigned allSignatures = (1u << signatureCount) - 1;

    struct Text {
        const uint8_t *data = nullptr;
        unsigned size = 0;

        unsigned tlvOffset = 0;

        void render(char *out, unsigned capacity) const {
            if (!capacity) return;
            unsigned n = size < capacity ? size : capacity - 1;
            for (unsigned i = 0; i < n; ++i)
                out[i] = data[i] >= 32 && data[i] < 127 ? char(data[i]) : '.';
            out[n] = 0;
        }

        Text lineWithMarker(const Signature &sig) const {
            const unsigned markerSize = unsigned(strlen(sig.marker));
            for (unsigned i = 0; i + markerSize <= size; ++i) {
                if (data[i] != uint8_t(sig.marker[0]) || memcmp(data + i, sig.marker, markerSize)) continue;
                if (i) {
                    const uint8_t prev = data[i - 1];
                    if ((prev >= 'A' && prev <= 'Z') || (prev >= 'a' && prev <= 'z') ||
                        (prev >= '0' && prev <= '9') || prev == '_') continue;
                }
                unsigned start = i, end = i + markerSize;
                while (start && data[start - 1] != '\n' && data[start - 1] != '\r') --start;
                while (end < size && data[end] != '\n' && data[end] != '\r') ++end;
                return {data + start, end - start, tlvOffset};
            }
            return {};
        }

    };

    // MediaTek UNI_EVENT_FW_LOG_FORMAT; mt7925_mcu_uni_debug_msg_event also
    // recognizes the leading '(' and the length-prefixed a8/type2 text form.
    static bool decodeFormat(const uint8_t *tag, unsigned len, Text &text) {
        if (len < 8) return false;
        const uint8_t *msg = tag + 8;
        const unsigned n = len - 8;
        if (!n) return true;
        if (msg[0] == 0xa8) {
            if (n < 2) return false;
            const unsigned type = msg[1] & 7;
            if (type == 0) return n >= 12u + 4u * (msg[1] >> 3); // Indexed record header.
            if (type != 2) return true;
            if (n < 8 || msg[2] > n - 8) return false;
            text = {msg + 8, msg[2]};
        } else if (tag[4] == 3 || msg[0] == '(') {
            text = {msg, n};
        }
        return true;
    }

    static unsigned le16(const uint8_t *p) { return p[0] | (unsigned(p[1]) << 8); }

    template <class Visitor>
    static bool forEachText(const uint8_t *p, unsigned len, unsigned capacity, Visitor visit) {
        if (!p || len < 48 || len > capacity || (p[3] >> 3) != 7 ||
            p[36] != 0x04 || (p[38] & 6) != 6) return false;
        // DMA may include padding. The UNI length is measured from RXD offset 32.
        const unsigned end = 32 + le16(p + 32);
        if (end < 48 || end > len) return false;
        // Validate the entire event before publishing any text from it.
        for (unsigned pass = 0; pass < 2; ++pass) {
            for (unsigned pos = 48; pos < end; ) {
                if (end - pos < 4) return false;
                const uint8_t *tag = p + pos;
                const unsigned size = le16(tag + 2);
                if (size < 4 || size > end - pos) return false;
                if (le16(tag) == 0) {
                    Text text;
                    if (!decodeFormat(tag, size, text)) return false;
                    if (pass && text.size) {
                        unsigned used = 0;
                        while (used < text.size && text.data[used]) ++used;
                        text.size = used;
                        text.tlvOffset = pos;
                        if (used) visit(text);
                    }
                }
                pos += size;
            }
        }
        return true;
    }

    unsigned dumps = 0;
    unsigned phyMask = 0;

    template <class General, class Phy>
    void capture(const uint8_t *p, unsigned len, unsigned capacity, General general, Phy phy) {
        if (dumps == generalLimit && phyMask == allSignatures) return;
        forEachText(p, len, capacity, [&](Text text) {
            if (dumps < generalLimit) general(dumps++, text);
            for (unsigned i = 0; i < signatureCount; ++i) {
                if (phyMask & (1u << i)) continue;
                const auto match = text.lineWithMarker(signatures[i]);
                if (match.size) {
                    phy(signatures[i].property, match);
                    phyMask |= 1u << i;
                }
            }
        });
    }
};
