// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>
#include "MtkScanSsid.hpp"

// Ordinary 6 GHz primaries (1+4n). Channel 2 at 5935 MHz has a different operating class.
struct MtkSixScan {
    struct Peer { uint8_t bssid[6] = {}, ssid[32] = {}, ssidLen = 0, channel = 0; };
    uint64_t hintedAt[59] = {}, deadline = 0, domain = 0;
    char requestedCountry[2] = {};
    uint8_t requestedChannel = 0, seq = 0, count = 0, visited = 0, channels[59] = {};
    bool capable = false, pending = false, active = false, done = false;
    uint32_t scans = 0, hits = 0, requestedDomain = 0;
    bool nativeFirst = false;
    struct TwoHome {
        bool active = false, cancelTried = false;
        uint64_t link = 0, survey = 0;
        uint32_t firmware = 0, attempt = 0, keyInstalls = 0;
        uint8_t channel = 0, bssid[6]{}, nextPsc = 0;

        // Consume the attempt before sending the blocking firmware command.
        bool takeCancel(bool due) {
            if (!due || cancelTried) return false;
            cancelTried = true;
            return true;
        }
    } twoHome;
    static bool completedTwoHome(bool sameOwner, int rc, unsigned planned, unsigned visited) {
        return sameOwner && !rc && planned && visited == planned;
    }
    // One Native request may extend its existing physical scan by one passive channel.
    struct Menu {
        uint64_t grant = 0, key = 0, cancelAt = 0;
        uint32_t domain = 0, fw = 0, attempt = 0, replies = 0;
        uint8_t token = 0, channel = 0, neighbor[6]{};
    } menu;
    uint32_t rnrFw = 0, rnrAttempt = 0;
    bool menuHintValid = false;
    uint64_t nativeNext = 0;
    uint32_t nativeDomain = 0;
    uint8_t nativePsc = 0;
    enum { MAX_PEERS = 16 };
    Peer peers[MAX_PEERS] = {};
    uint8_t peerCount = 0;
    void notePeer(const uint8_t *f, unsigned n, uint8_t channel) {
        if (!active || n < 36 || !primary(channel)) return;
        unsigned ci=0;
        while (ci<count && channels[ci]!=channel) ++ci;
        if (ci==count) return;
        ++hits;
        unsigned i=0;
        while (i<peerCount && (peers[i].channel!=channel || memcmp(peers[i].bssid,f+16,6))) ++i;
        if (i==MAX_PEERS) return;
        if (i==peerCount) {
            peers[i]=Peer{}; memcpy(peers[i].bssid,f+16,6); peers[i].channel=channel; ++peerCount;
        }
        peers[i].ssidLen = mtkScanSsid(f+36, n-36, peers[i].ssid);
    }

    static bool primary(unsigned ch) { return ch && ch <= 233 && (ch & 3u) == 1; }
    static bool permits(uint64_t mask, unsigned ch) { return primary(ch) && (mask & (uint64_t(1) << (ch / 4))); }
    static uint64_t firstGroup(uint64_t remaining) {
        uint64_t group = 0;
        for (unsigned n = 0; n < 3 && remaining; ++n) {
            const uint64_t first = remaining & (~remaining + 1);
            group |= first;
            remaining &= ~first;
        }
        return group;
    }
    static unsigned groupChannels(uint64_t group, uint64_t allowed, uint8_t *channels = nullptr) {
        if (!group || (group & ~allowed) || (group >> 59)) return 0;
        unsigned count = 0;
        for (unsigned i = 0; group; ++i, group >>= 1) {
            if (!(group & 1)) continue;
            if (count == 3) return 0;
            if (channels) channels[count] = uint8_t(1 + 4 * i);
            ++count;
        }
        return count;
    }
    // wireless-regdb 412d41068c46, whole 20 MHz passband inside a published rule.
    // Every channel is further restricted to passive, indoor-only discovery.
    static uint64_t allowed(const char *cc) {
        struct Group { const char *names; uint64_t mask; };
        static const Group groups[] = {
            {"ADAEALATAZBABEBGBHCHCLCYCZDEDKEEEGESFIFOFRGBGEGIGRHKHNHRHUIDIEILIMINIQISITJOJPKEKWKYKZLILTLULVMAMCMDMEMKMNMOMTMUMXMYNANLNONZOMPFPHPKPLPTPYQARORSRUSESGSISKSMTGTHTNTRTWTZUAVAVNWFZA", 0xffffffULL},
            {"AU", 0xffffffffULL},
            {"GT", 0x7ffbfffffffffffULL},
            {"ARBRCACOCRDOKRPESASVUS", 0x7ffffffffffffffULL},
        };
        for (const Group &g : groups)
            for (const char *p = g.names; *p; p += 2)
                if (p[0] == cc[0] && p[1] == cc[1]) return g.mask;
        return 0;
    }
    struct RnrReport {
        struct Neighbor {
            uint8_t op, primary, length;
            uint8_t bssid[6]; // all zero means this entry has no usable BSSID
        };
        enum { capacity = 4 };
        Neighbor neighbors[capacity];
        unsigned total;
        bool incomplete;
        bool parsed;
        uint8_t country[2];

        void add(const uint8_t *info, uint8_t length, uint8_t op, uint8_t ch) {
            if (total++ >= capacity) return;
            auto &n = neighbors[total-1];
            n.op = op; n.primary = ch; n.length = length;
            // Type 0, known layouts only: offset, BSSID, then optional fields.
            // In particular, a short SSID is not a truncated BSSID.
            if ((length == 7 || length == 8 || length == 9 || length == 11 ||
                 length == 12 || length == 13 || length == 16) && !(info[1] & 1))
                memcpy(n.bssid, info + 1, sizeof(n.bssid));
        }
    };
    RnrReport lastRnr{};
    uint8_t rnrSource[6]{}, rnrSourceChannel = 0;
    uint64_t rnrSeenMs = 0;
    bool rnrPending = false;
    uint32_t inspectedBeacons = 0, parsedBeacons = 0, withRf3Neighbors = 0, publishedBeacons = 0;
    uint8_t inspectedCountry[2]{}, inspectedBssid[6]{};
    uint64_t inspectedMs = 0;

    static bool sourceIes(const uint8_t *p, unsigned len, unsigned cap, uint16_t &prefix, bool &hasRnr) {
        prefix = 0; hasRnr = false;
        bool fragment = false;
        for (unsigned off = 0; off < len;) {
            if (len - off < 2 || unsigned(p[off + 1]) > len - off - 2) return false;
            const unsigned end = off + 2 + p[off + 1];
            const bool source = p[off] == 201 || (fragment && p[off] == 242);
            if (source) {
                if (end > cap || p[off] == 242 || p[off + 1] == 0) return false;
                for (unsigned pos = off + 2; pos < end;) {
                    if (end - pos < 4 || !p[pos + 1]) return false;
                    const unsigned count = 1u + (p[pos] >> 4);
                    const unsigned bytes = count * p[pos + 1];
                    if (bytes > end - pos - 4) return false;
                    pos += 4 + bytes;
                }
                hasRnr = true;
            }
            fragment = source && p[off + 1] == 255;
            if (end <= cap) prefix = (uint16_t)end;
            off = end;
        }
        return true;
    }

    static bool sameSourceElements(const uint8_t *old, unsigned oldLen,
                                   const uint8_t *next, unsigned nextLen) {
        unsigned offsets[2] = {};
        bool fragment[2] = {};
        const uint8_t *ies[2] = {old, next};
        const unsigned limit[2] = {oldLen, nextLen};
        for (;;) {
            const uint8_t *found[2] = {};
            for (unsigned side = 0; side < 2; ++side) {
                while (offsets[side] < limit[side]) {
                    const unsigned off = offsets[side];
                    const uint8_t *p = ies[side] + off;
                    if (limit[side] - off < 2 || unsigned(p[1]) > limit[side] - off - 2) return false;
                    offsets[side] += 2 + p[1];
                    const bool relevant = p[0] == 201 || (fragment[side] && p[0] == 242);
                    fragment[side] = relevant && p[1] == 255;
                    if (relevant) { found[side] = p; break; }
                }
            }
            if (!found[0] || !found[1]) return found[0] == found[1];
            if (found[0][1] != found[1][1] || memcmp(found[0], found[1], 2u + found[0][1])) return false;
        }
    }

    static uint64_t rnr(const uint8_t *ies, unsigned len, RnrReport *report = nullptr) {
        uint64_t found = 0;
        for (unsigned off = 0; off < len;) {
            if (len-off < 2 || ies[off+1] > len-off-2) return 0;
            const unsigned id = ies[off], size = ies[off+1];
            const uint8_t *p = ies+off+2;
            if (report && id == 7 && size >= 3 && p[0] >= 'A' && p[0] <= 'Z' && p[1] >= 'A' && p[1] <= 'Z')
                memcpy(report->country, p, 2);
            if (id == 201) {
                // Do not publish a partial advertisement. The discovery policy
                // still interprets unfragmented TBTT fields as it did before.
                if (report && (!size || (size == 255 && len-off-2-size >= 2 && p[size] == 242)))
                    report->incomplete = true;
                for (unsigned pos = 0; pos < size;) {
                    if (size-pos < 4) return 0;
                    const uint8_t head=p[pos], stride=p[pos+1], op=p[pos+2], ch=p[pos+3];
                    const unsigned count=(head >> 4) + 1;
                    if (!stride || count*stride > size-pos-4) return 0;
                    // Same interpretation as cfg80211_parse_colocated_ap: use
                    // the reported primary as a listening hint, never as a BSS.
                    // A 320 MHz AP advertises global class 137 and its primary 20 MHz
                    // channel in this RNR. Discovery does not imply a 320 MHz client.
                    const bool sixClass = (op >= 131 && op <= 135) || op == 137;
                    if ((head & 3) == 0 && sixClass && primary(ch)) {
                        found |= uint64_t(1) << (ch/4);
                        if (report)
                            for (unsigned i=0; i<count; ++i)
                                report->add(p+pos+4+i*stride, stride, op, ch);
                    }
                    pos += 4 + count*stride;
                }
            }
            off += 2 + size;
        }
        if (report) report->parsed = !report->incomplete;
        return found;
    }

    void noteRnr(uint64_t mask, uint64_t now) {
        for (unsigned i=0; mask; ++i, mask >>= 1)
            if (mask & 1) hintedAt[i] = now;
    }
    uint8_t freshestHint(uint64_t allowedMask, uint64_t now) const {
        uint64_t newest = 0;
        uint8_t channel = 0;
        for (unsigned i = 0; i < 59; ++i) {
            const uint64_t at = hintedAt[i];
            if (!(allowedMask & (uint64_t(1) << i)) || !at || now < at || now - at > 60000) continue;
            if (!channel || at > newest) { newest = at; channel = uint8_t(1 + 4 * i); }
        }
        return channel;
    }
    static uint64_t surveyMask(uint64_t allowedMask, uint8_t target, uint8_t &cursor) {
        constexpr unsigned pscCount = 15, channelsPerSweep = 4;
        uint64_t selected = permits(allowedMask, target) ? uint64_t(1) << (target / 4) : 0;
        unsigned count = selected ? 1 : 0;
        for (unsigned i = 0; i < pscCount && count < channelsPerSweep; ++i) {
            const uint8_t channel = 5 + 16 * (cursor % pscCount);
            cursor = (cursor + 1) % pscCount;
            const uint64_t bit = uint64_t(1) << (channel / 4);
            if (!(allowedMask & bit) || (selected & bit)) continue;
            selected |= bit;
            ++count;
        }
        return selected;
    }
    unsigned plan(uint64_t allowedMask, uint8_t target, uint64_t now, uint64_t survey = 0) {
        count = 0;
        if (survey) {
            if (survey & ~allowedMask) return 0;
            for (unsigned i = 0; i < 59; ++i)
                if (survey & (uint64_t(1) << i)) channels[count++] = uint8_t(1 + 4 * i);
        } else if (target) {
            if (permits(allowedMask,target)) channels[count++] = target;
        } else {
            for (unsigned i=0; i<59; ++i) {
                const uint8_t ch = uint8_t(1+4*i);
                const bool recent = hintedAt[i] && now >= hintedAt[i] && now - hintedAt[i] <= 60000;
                if (permits(allowedMask,ch) && ((ch & 15) == 5 || recent)) channels[count++] = ch;
            }
        }
        return count;
    }
    static unsigned domainTail(uint8_t *p, uint64_t mask) {
        unsigned n=0;
        for (unsigned i=0; i<59; ++i) {
            if (!(mask & (uint64_t(1)<<i))) continue;
            uint8_t *row = p + 8*n++;
            row[0]=uint8_t(1+4*i); row[4]=2; row[5]=2; // NO_IR | INDOOR_ONLY
        }
        return n;
    }
    // GEN4M scan request: 4-byte header, REQ, CHANNEL. Linux's wildcard SSID,
    // BSSID and MISC TLVs are also retained. Zeroed active/probes means passive.
    enum { WIRE = 4+20+368+16+136+12 };
    void request(uint8_t *p) const {
        memset(p,0,WIRE);
        p[0]=uint8_t(0x80|seq); p[4]=1; p[6]=20; p[10]=1u<<5;
        // Passive scan dwell must allow an ordinary 100-TU beacon on one channel.
        p[12]=120; p[14]=120;
        uint8_t *ssid=p+24; ssid[0]=10; ssid[2]=0x70; ssid[3]=1; ssid[4]=1;
        uint8_t *bssid=ssid+368; bssid[0]=11; bssid[2]=16; memset(bssid+4,255,6);
        uint8_t *list=bssid+16; list[0]=12; list[2]=136; list[4]=4; list[5]=count;
        for (unsigned i=0;i<count;++i) { list[8+2*i]=3; list[9+2*i]=channels[i]; }
        uint8_t *misc=list+136; misc[0]=14; misc[2]=12;
    }
    bool scanDone(const uint8_t *p,unsigned len,unsigned capacity) {
        if (!active || len<60 || len>capacity || p[36]!=0x0e || (p[38]&6)!=6 ||
            (p[44]&0x7f)!=seq) return false;
        const unsigned end=32u+p[32]+(unsigned(p[33])<<8);
        if (end<60 || end>len) return false;
        bool basic=false; uint8_t scanned=0;
        for (unsigned off=48;off<end;) {
            if (end-off<4) return false;
            const unsigned tag=p[off] | (unsigned(p[off+1])<<8), size=p[off+2] | (unsigned(p[off+3])<<8);
            if (size<4 || size%4 || size>end-off) return false;
            if (!tag) { if (basic || size!=12) return false; basic=true; scanned=p[off+4]; }
            off+=size;
        }
        if (basic) { done=true; visited=scanned; }
        return basic;
    }
};
