// Channel-width selection, extracted from parseAp() so the host tests can exercise the real decision.
//
// It lives in a header for the same reason MtkHe.hpp does: the kext and tests/mtk_bw_test.cpp then compile the
// identical code. Before this split the 20/40/80/160 chain only existed as inline statements in MtkJoin.cpp and
// could not be tested without the hardware.
//
// Nothing here talks to the device, reads registers or allocates; it is a pure function of the AP's advertised
// elements plus three boot-time switches.
#pragma once

#include <stdint.h>

// chBw encoding is the firmware's CMD_CBW_*: 0 = 20, 1 = 40, 2 = 80, 3 = 160 MHz.
struct MtkBwInput {
    uint8_t tgtCh = 0;
    bool apHt = false;
    uint8_t apHtOp = 0;        // HT Operation: bit2 = 40 MHz permitted, bits1:0 = secondary channel offset
    bool apVht = false;
    // VHT Operation channel width. 1 covers "80 or 160" and is disambiguated by the two centre
    // segments; 2 is the legacy 160 spelling (or 80+80); 3 is 80+80. This driver only uses 1 and 2.
    uint8_t vhtWidth = 0;
    uint8_t vhtSeg0 = 0;       // VHT Operation centre-frequency segment 0
    uint8_t vhtSeg1 = 0;       // VHT Operation centre-frequency segment 1 (802.11ac: 0 unless width 1)
    uint32_t vhtCap = 0;       // VHT Capabilities word; bits 3:2: 1 = 160, 2 = 160 and 80+80, 3 reserved
    bool heOn = false;         // mtkhe
    bool he160On = false;      // mtkhe160
    bool he160Ok = false;      // AP's HE Capabilities really describe a usable 160 MHz link (mtkHe160Usable)
    uint8_t maxBw = 2;         // MtkMaxBw
    bool htActive = false;     // association negotiated HT (the caller's view of joinHtPass)
};

struct MtkBwResult {
    uint8_t chBw = 0;
    uint8_t chCenter = 0;
};

// ---- channel domain ---------------------------------------------------------------------------------
// Every value below arrives from a beacon we did not write, and the DS Parameter element that carries the
// primary channel is *not* length-guarded beyond being one byte -- a malformed beacon can hand us any 0..255.
// Two shipped defects came from doing arithmetic on such a value: (20-36)/16 is -1 in integer maths, so a
// primary channel of 20 produced an "80 MHz centre" of 26, and 1 - 2 on a uint8_t wrapped to 255. Both are
// silently unworkable -- no ASan, no UBSan, no crash, just a radio parked on a channel that does not exist.
// So: the domain is checked first, and every centre is looked up rather than computed.
static inline bool mtkBwCh24(uint8_t c) { return c >= 1 && c <= 13; }   // 14 is 20 MHz only, by regulation
static inline bool mtkBwCh5(uint8_t c) {
    // The real 5 GHz channel numbers, not ranges: 37, 129 and friends are not channels, and treating the
    // range as contiguous let 37 through to produce a centre of 39 for a channel that cannot exist.
    switch (c) {
        case 36: case 40: case 44: case 48:
        case 52: case 56: case 60: case 64:
        case 100: case 104: case 108: case 112:
        case 116: case 120: case 124: case 128:
        case 132: case 136: case 140: case 144:
        case 149: case 153: case 157: case 161:
        case 165: return true;
        default: return false;
    }
}
// 14 is a legal 2.4 GHz channel (Japan) but has no 40 MHz partner, so it is accepted as a *channel* while
// mtkBwCentre40() still refuses to widen it.
static inline bool mtkBwChAny(uint8_t c) { return mtkBwCh24(c) || c == 14 || mtkBwCh5(c); }

// 80 MHz groups per 802.11 Table 9-253. 165 belongs to no group; 0 means "this channel has no 80 MHz centre".
static inline uint8_t mtkBwCentre80(uint8_t c) {
    if (c >= 36 && c <= 48) return 42;
    if (c >= 52 && c <= 64) return 58;
    if (c >= 100 && c <= 112) return 106;
    if (c >= 116 && c <= 128) return 122;
    if (c >= 132 && c <= 144) return 138;
    if (c >= 149 && c <= 161) return 155;
    return 0;
}

// 160 MHz groups. A 160 MHz block is eight 20 MHz channels, and in 5 GHz there are exactly two: 36-64
// (centre 50) and 100-128 (centre 114). My first version wrote 100-144, which is nine channels -- 180 MHz.
// Channels 132-144 are their own 80 MHz group and are not part of any 160 MHz block, so a primary of 132 must
// never be paired with centre 114. The property test caught this in an early run of the fix itself.
static inline uint8_t mtkBwCentre160(uint8_t c) {
    if (c >= 36 && c <= 64) return 50;
    if (c >= 100 && c <= 128) return 114;
    return 0;
}

// HT Operation secondary channel offset: 0 = none, 1 = above, 3 = below, **2 = reserved**. Treating "& 3" as a
// boolean accepted the reserved value and used it as "below"; no shipping AP sends 2, which is why that one
// would only ever have failed on somebody else's hardware.
static inline bool mtkBwCentre40(uint8_t tgtCh, uint8_t apHtOp, uint8_t *out) {
    if (!(apHtOp & 4)) return false;                    // bit 2: 40 MHz operation permitted
    if (tgtCh <= 14 ? !mtkBwCh24(tgtCh) : !mtkBwCh5(tgtCh)) return false;
    const uint8_t sco = (uint8_t)(apHtOp & 3);
    // The secondary channel is the primary +/- 4; the centre sits halfway, at +/- 2. Checking the *secondary*
    // is what makes this correct -- the centre itself is usually not a channel number at all (36 -> 40 is a
    // legal pair whose centre 38 is not a channel), so validating the centre would have disabled 40 MHz on
    // every real AP.
    if (sco == 1) {                                     // secondary above: centre = primary + 2
        if (!mtkBwChAny(tgtCh) || !mtkBwChAny((uint8_t)(tgtCh + 4))) return false;
        *out = (uint8_t)(tgtCh + 2);
        return true;
    }
    if (sco == 3) {                                     // secondary below: centre = primary - 2, never underflow
        if (tgtCh < 5 || !mtkBwChAny(tgtCh) || !mtkBwChAny((uint8_t)(tgtCh - 4))) return false;
        *out = (uint8_t)(tgtCh - 2);
        return true;
    }
    return false;                                       // 0 = no secondary, 2 = reserved
}

// The secondary is adjacent to the primary inside its own 40 MHz pair. For a
// wider channel the overall center can lie on the other side of that pair.
static inline uint8_t mtkJoinRocSco(uint8_t primary, uint8_t center, uint8_t width,
                                     uint8_t htPrimary, uint8_t htOp) {
    uint8_t pairCenter;
    if (primary != htPrimary || !mtkBwCentre40(primary, htOp, &pairCenter)) return 0;
    const uint8_t sco = htOp & 3;
    if (width == 1) return pairCenter == center ? sco : 0;
    if (!mtkBwCh5(primary) || (width != 2 && width != 3)) return 0;
    const uint8_t group = width == 2 ? mtkBwCentre80(primary) : mtkBwCentre160(primary);
    if (!group || center != group) return 0;
    const int lowestPrimary = group - (width == 2 ? 6 : 14);
    const uint8_t pairSco = ((primary - lowestPrimary) / 4) % 2 == 0 ? 1 : 3;
    return sco == pairSco ? sco : 0;
}

// True when the VHT elements really describe a contiguous 160 MHz BSS for this primary channel.
// c80/c160 are the group-table centres for that primary; both must exist. VHT Capabilities bits 3:2
// say whether 160 is offered at all: 1 = 160, 2 = 160 and 80+80, 0 = neither, 3 = reserved.
// 80+80 is deliberately not a way to obtain 160 (the firmware has no 80+80 path).
static inline bool mtkBwVht160(uint8_t vhtWidth, uint8_t seg0, uint8_t seg1, uint32_t vhtCap,
                               uint8_t c80, uint8_t c160) {
    const uint8_t cap160 = (uint8_t)((vhtCap >> 2) & 3);
    if (cap160 != 1 && cap160 != 2) return false;      // never 3 (reserved) and never 0
    if (!c80 || !c160) return false;
    if (vhtWidth == 1) return seg0 == c80 && seg1 == c160;   // revised spelling
    if (vhtWidth == 2) return seg0 == c160 && seg1 == 0;     // legacy spelling, fail closed on seg1 != 0
    return false;                                      // 0 = 20/40, 3 = 80+80
}

static inline MtkBwResult mtkSelectBw(const MtkBwInput &in) {
    MtkBwResult r;
    r.chCenter = in.tgtCh;
    if (!mtkBwChAny(in.tgtCh)) return r;                // nothing sane to do with an impossible channel

    uint8_t c40 = 0;
    const bool have40 = in.apHt && mtkBwCentre40(in.tgtCh, in.apHtOp, &c40);
    if (have40) {
        r.chBw = 1;
        r.chCenter = c40;
    }
    // 80 MHz: the width field says "80 or 160", so the centre has to come from the group table, and a channel
    // that belongs to no group simply cannot be used at 80.
    const uint8_t c80 = in.tgtCh > 14 ? mtkBwCentre80(in.tgtCh) : 0;
    if (in.apVht && in.vhtWidth >= 1 && c80) {
        r.chBw = 2;
        r.chCenter = c80;
    }
    // 160 MHz. Two on-air spellings are accepted, both anchored to the group tables above, so a malformed
    // beacon cannot move the radio off its primary 80 MHz block:
    //   revised: width 1, segment 0 = the primary 80 MHz centre, segment 1 = the full 160 MHz centre;
    //   legacy:  width 2, segment 0 = the full 160 MHz centre and segment 1 == 0.
    // The 8-channel separation of the revised spelling follows from both segments being the valid centres
    // for this primary, so it is not checked separately. Width 3 is 80+80: there is no firmware path for it
    // here and it is never upgraded to 160. EXT_NSS_BW and HE-only 160 advertisements are likewise not
    // consumed by this decision; those are explicit gaps, not fabricated support.
    // he160Ok additionally requires the AP's HE side to describe 160 MHz (PHY0 bit plus both 160 MHz maps):
    // the link state feeds he160Active into our own HE Capabilities element and the BSS HE record, so a
    // VHT-only 160 decision must not advertise HE160. If that guard fails the 80 MHz result above stands.
    const uint8_t c160 = in.tgtCh > 14 ? mtkBwCentre160(in.tgtCh) : 0;
    const bool vht160 = c80 && c160 && mtkBwVht160(in.vhtWidth, in.vhtSeg0, in.vhtSeg1, in.vhtCap, c80, c160);
    if (in.heOn && in.he160On && in.he160Ok && in.maxBw >= 3 && in.apVht && in.tgtCh > 14 && vht160) {
        r.chBw = 3;
        r.chCenter = c160;
    }
    // MtkMaxBw caps the result. Recompute the centre for the width we actually drop to, keeping the same
    // guards as the primary decision -- the old clamp only re-checked the secondary-offset side, so a
    // non-HT AP could still come out of here with 40 MHz.
    if (r.chBw > in.maxBw) {
        const uint8_t want = in.maxBw;
        if (want >= 2 && c80) {
            r.chBw = 2;
            r.chCenter = c80;
        } else if (want >= 1 && have40) {
            r.chBw = 1;
            r.chCenter = c40;
        } else {
            r.chBw = 0;
            r.chCenter = in.tgtCh;
        }
    }
    return r;
}
