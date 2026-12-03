// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

// MT6639/5275 nicUniCmdSetCSI and nicUniEventCsiData, with the nested
// gen4m CSI event format. RSSI and SNR are raw firmware metadata. Neither
// their common RF reference nor the SNR encoding is established for 5275.
struct MtkCsiCapture {
    static constexpr unsigned requestSize = 56;
    static constexpr unsigned maxInner = 2500; // ProcessCSIDataEvent, RVA 0x12d4f3
    struct Sample {
        int8_t rssi = 0;
        uint8_t snr = 0, cbw = 0, dbw = 0, primary = 0, band = 0, version = 0;
        uint16_t tx = 0, rx = 0, tones = 0;
        uint32_t chain = 0;
    };
    enum Result { Unrelated, Malformed, NotPeer, Fragment, Metadata, InvalidSignal };

    // The primary-20 index counts upward from the lowest 20 MHz channel.
    // Packet bandwidth may be narrower than channel bandwidth (e.g. beacons).
    static bool onChannel(const Sample &sample, uint8_t primary, uint8_t center, uint8_t width) {
        if (width > 3 || sample.cbw != width || sample.dbw > width ||
            sample.primary >= (1u << width) || !primary || !center) return false;
        const int lowest = int(center) - 2 * ((1 << width) - 1);
        return int(primary) == lowest + 4 * int(sample.primary);
    }

    static bool request(uint8_t (&out)[requestSize], uint8_t band, bool start, uint8_t seq) {
        memset(out, 0, sizeof(out));
        if (band > 1 || !seq || seq > 15) return false;
        out[0] = requestSize;
        out[3] = 0x41;
        out[5] = 0x40;
        out[32] = requestSize - 32;
        out[34] = 0x4a;
        out[37] = 0xa0;
        out[39] = seq;
        out[43] = 7; // UNI | SET | ACK
        out[48] = band;
        out[52] = start ? 1 : 0;
        out[54] = 4;
        return true;
    }

    static bool ack(const uint8_t *p, unsigned n, unsigned cap, uint8_t ring,
                    uint8_t seq, uint32_t &status) {
        if (!seq || seq > 15 || !event(p, n, cap, ring) || p[36] != 1 ||
            p[37] != seq || (p[38] & 6) != 2 || extent(p, n) != 52 ||
            p[44] != 0x4a || !zeros(p + 45, 3)) return false;
        status = le32(p + 48);
        return true;
    }

    static Result parse(const uint8_t *p, unsigned n, unsigned cap, uint8_t ring,
                        const uint8_t peer[6], uint8_t band, Sample &sample) {
        sample = {};
        if (!event(p, n, cap, ring) || p[36] != 0x4a || (p[38] & 6) != 6)
            return Unrelated;
        if (!peer || (peer[0] & 1) || zeros(peer, 6) || band > 1) return NotPeer;
        const unsigned end = extent(p, n);
        if (end < 60 || end - 52 > maxInner || le16(p + 48) != 0 ||
            le16(p + 50) != end - 48) return Malformed;

        Fields fields{};
        if (!fields.read(p + 52, end - 52)) return Malformed;
        if (memcmp(fields.ta, peer, 6) || fields.value[4] != band) return NotPeer;
        if (fields.value[21] > 1) return Malformed;
        if (fields.value[20] || fields.value[21]) return Fragment;
        const uint32_t tones = fields.value[5], cbw = fields.value[1], dbw = fields.value[8];
        if (!tones || tones > 1024 || fields.iBytes != 2 * tones || fields.qBytes != 2 * tones ||
            cbw > 4 || dbw > cbw || fields.value[9] >= (1u << cbw) ||
            fields.value[0] > 255) return Malformed;
        const uint32_t rssi = fields.value[2], snr = fields.value[3];
        // Both LE32 zero-extension of a byte and sign-extension of a negative
        // RSSI occur in host APIs. Never silently discard other upper bits.
        if ((rssi > 255 && rssi < 0xffffff80u) || snr > 255) return Malformed;
        sample.version = static_cast<uint8_t>(fields.value[0]);
        sample.band = band;
        sample.cbw = static_cast<uint8_t>(cbw);
        sample.dbw = static_cast<uint8_t>(dbw);
        sample.primary = static_cast<uint8_t>(fields.value[9]);
        sample.tones = static_cast<uint16_t>(tones);
        sample.tx = static_cast<uint16_t>(fields.value[18] >> 16);
        sample.rx = static_cast<uint16_t>(fields.value[18]);
        sample.chain = fields.value[17]; // opaque H index, not the RSSI/SNR antenna identity
        sample.rssi = static_cast<int8_t>(rssi & 255);
        sample.snr = static_cast<uint8_t>(snr);
        if (sample.rssi >= 0 || sample.rssi == -128 || !sample.snr || sample.snr == 255)
            return InvalidSignal;
        return Metadata;
    }

private:
    static uint16_t le16(const uint8_t *p) { return uint16_t(p[0]) | uint16_t(p[1]) << 8; }
    static uint32_t le32(const uint8_t *p) { return uint32_t(le16(p)) | uint32_t(le16(p + 2)) << 16; }
    static bool zeros(const uint8_t *p, unsigned size) {
        for (unsigned i = 0; i < size; ++i) if (p[i]) return false;
        return true;
    }
    static bool event(const uint8_t *p, unsigned n, unsigned cap, uint8_t ring) {
        return p && n >= 44 && n <= cap && (ring == 1 || ring == 2) &&
               (p[3] >> 3) == 7 && (p[2] & 15) != 1;
    }
    static unsigned extent(const uint8_t *p, unsigned n) {
        const unsigned end = 32u + le16(p + 32);
        return end <= n && n - end <= 3 && zeros(p + end, n - end) ? end : 0;
    }

    struct Fields {
        uint32_t value[24]{};
        uint32_t seen = 0;
        unsigned iBytes = 0, qBytes = 0;
        const uint8_t *ta = nullptr; // used only during parsing
        bool read(const uint8_t *p, unsigned size) {
            unsigned last = 0;
            while (size) {
                // Documented MT7925 report 22 appends exactly 36 zero bytes
                // after tag 25. Accept this signature only in that layout.
                if (value[0] == 22 && last == 25 && size == 36 && zeros(p, size)) break;
                if (size < 8) return false;
                const uint32_t tag = le32(p), len = le32(p + 4);
                p += 8;
                size -= 8;
                if (tag > 25 || len > size || (seen & (1u << tag))) return false;
                seen |= 1u << tag;
                switch (tag) {
                    case 6: iBytes = len; break; // never inspect, copy or retain I/Q
                    case 7: qBytes = len; break;
                    case 10:
                        if (len != 8) return false;
                        ta = p;
                        break;
                    case 13: case 14:
                        if (len > 40 || (len & 3)) return false;
                        break;
                    case 24:
                        if (len != 8) return false;
                        break;
                    case 25:
                        if (len != 4) return false;
                        break;
                    default:
                        if (len != 4) return false;
                        value[tag] = le32(p);
                        break;
                }
                last = tag;
                p += len;
                size -= len;
            }
            // Each needed field must be observed, including the H and TX/RX
            // indices, channel geometry, both arrays and both segment flags.
            constexpr uint32_t required = 0x7ffu | (1u << 12) | (1u << 17) | (1u << 18) |
                                          (1u << 20) | (1u << 21);
            return (seen & required) == required;
        }
    };
};
