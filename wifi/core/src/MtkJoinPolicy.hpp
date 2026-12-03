// <wtl> project: mtkwlan | file: src/MtkJoinPolicy.hpp | author: watchthelight </wtl>
// The association-retry policy and the HE view of the BSS/STA records, lifted out of MtkJoin.cpp.
//
// Why a header: the driver TU includes IOKit and can only be built with the kext SDK, so the host tests
// (tests/mtk_joinfix_test.cpp) would otherwise have to re-implement the decision they are supposed to pin
// down. This is the same split MtkBw.hpp already uses for parseAp(): the kext and the test compile one copy.
#pragma once
#include <stdint.h>

// What joinService() case 3 does after one association response or one phase timeout.
enum MtkAssocNext {
    MTK_ASSOC_ACCEPT = 0,   // status 0: record the association
    MTK_ASSOC_RESEND = 1,   // no answer yet and tries left: resend the same request
    MTK_ASSOC_LEGACY = 2,   // HT/HE association failed or timed out: retry once without HT/VHT/HE
    MTK_ASSOC_FAIL = 3      // no retry left
};

// `answered` separates a response frame (status meaningful) from a phase timeout (status unused).
// `htPass` is the request currently in flight: true means it carried HT/VHT/HE elements.
static inline MtkAssocNext mtkAssocNext(bool answered, uint16_t status, bool htPass, uint32_t tries,
                                        uint32_t maxTries) {
    if (answered) {
        if (status == 0) return MTK_ASSOC_ACCEPT;
        return htPass ? MTK_ASSOC_LEGACY : MTK_ASSOC_FAIL;
    }
    if (tries < maxTries) return MTK_ASSOC_RESEND;
    return htPass ? MTK_ASSOC_LEGACY : MTK_ASSOC_FAIL;
}

// Apply the legacy-retry transition. The retry goes out with joinHtPass=false, so no HT/VHT/HE element is
// sent and the success path records a legacy association. heActive/he160Active gate the BSS phymode byte,
// UNI_BSS_INFO_HE_BASIC, UNI_BSS_INFO_BSS_COLOR and the MtkHeActive/MtkHe160Active properties: leaving them
// set (0.13.2d66) told firmware and the log that an AX BSS was running while the peer had never received an
// HE element, and the AP answered with a legacy-only association.
static inline void mtkLegacyRetry(bool *htPass, bool *heActive, bool *he160Active) {
    *htPass = false;
    *heActive = false;
    *he160Active = false;
}

// Whether the BSS record may carry the AX bit and the HE_BASIC/BSS_COLOR TLVs. bssInfo(false) is the join
// request and must not advertise HE; bssInfo(true) is the final programming and follows the retry state.
static inline bool mtkHeBssOn(bool enable, bool heActive) { return enable && heActive; }

// BSS basic record phymode byte (mt76_connac_mcu.h:1524, filled by mt76_connac_get_phy_mode at
// mt7925/mcu.c:2794-2795): A | AN | AC on 5 GHz, B | G | GN on 2.4 GHz, plus AX5 (bit 7) / AX2 (bit 6)
// only when this association is HE. A legacy retry clears heActive, so the byte cannot claim AX.
static inline uint8_t mtkBssPhyMode(uint8_t tgtCh, bool enable, bool ht, bool vht, bool he) {
    const bool heNow = mtkHeBssOn(enable, he);
    return tgtCh > 14 ? (uint8_t)(0x01 | (ht ? 0x10 : 0) | (vht ? 0x20 : 0) | (heNow ? 0x80 : 0))
                      : (uint8_t)(0x02 | 0x04 | (ht ? 0x08 : 0) | (heNow ? 0x40 : 0));
}

// MtkW8Mode text. After a legacy retry heActive/vhtActive/htActive all describe the frame that was actually
// sent, so this string and the BSS phymode byte cannot disagree.
static inline const char *mtkJoinModeName(bool he, bool vht, bool ht) {
    return he ? "HE" : vht ? "VHT" : ht ? "HT" : "legacy 11a/g";
}

// STA_REC_PHY's HE bit and STA_REC_HE_V2 presence: HE follows a negotiated HT association, so a legacy
// retry (or a failed association) must not leave an HE station record behind.
static inline bool mtkHeStaOn(bool state, bool htActive, bool heActive) {
    return state && htActive && heActive;
}
