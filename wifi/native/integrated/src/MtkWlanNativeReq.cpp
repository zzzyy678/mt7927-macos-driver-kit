// <wtl> project: mtkwlannative | file: src/MtkWlanNativeReq.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Request handlers of the interface with layouts read from Apple's driver (apple80211_* payloads are the userland ioctl
// ABI of IOKit/80211/apple80211_ioctl.h; the offsets below were taken from AppleBCMWLANCore's handlers on 24H32 by
// ga403wm-hackintosh and re-checked in the 25G241 dump where the handler is dumped). Everything not implemented here is
// answered by the generated stubs at the end of this file (kIOReturnUnsupported, counted per slot).
#include "MtkWlanNativeIf.hpp"
#include "MtkWlanNative.hpp"
#include "MtkNativeTrace.hpp"
#include "MtkChanspec.h"
#include "MtkBeaconInfo.h"
#include "MtkCrypto.h"
#include "MtkNativeOwe.hpp"
#include "MtkNativeChannels.hpp"
#include <IOKit/IOLib.h>
#include <string.h>


namespace {
template <typename T>
inline void store(void *d, size_t off, T v) { memcpy((uint8_t *)d + off, &v, sizeof(v)); }
template <typename T>
inline T load(const void *d, size_t off) { T v; memcpy(&v, (const uint8_t *)d + off, sizeof(v)); return v; }
// what Apple's getRSSI / getRATE return while not associated, and getCHANNEL while no current channel can be read
const IOReturn kNotAssociated = (IOReturn)0xe0822403;
const IOReturn kNoChannel = (IOReturn)0xe0822801;
// the current channel as ChanSpecConvToApple80211Channel writes it (25G241): 0x4 40 MHz (+0x200 extension above),
// 0x400 80 MHz, 0x800 160 MHz (community APPLE80211_C_FLAG_160MHZ; the core reports 160 as bw==3), 0x100 DFS (52-144)
inline uint32_t linkChannelFlags(const mtk_link_info &li) {
    const bool six = li.rf_band == 3;
    uint32_t f = six ? 0x2000u : (li.channel > 14 ? 0x10u : 0x8u);
    if (!six && li.channel >= 52 && li.channel <= 144) f |= 0x100;
    if (li.bw == 3) f |= 0x800;                          // 160 MHz (was falling into the else: 20 MHz bug)
    else if (li.bw == 2) f |= 0x400;
    else if (li.bw == 1) f |= 0x4u | (li.center > li.channel ? 0x200u : 0u);
    else f |= 0x2;
    return f;
}
} // namespace

// the core's rate details (v5 core) while associated
bool MtkWlanNativeIf::rateInfo(mtk_rate_info *r) {
    bzero(r, sizeof(*r));
    r->size = sizeof(*r);
    return ops5 && linkUp() && ops5->get_rate_info(core, r) == 0;
}

// apple80211_channel_data: u32 version, then apple80211_channel {u32 version, u32 channel, u32 flags} at +4
IOReturn MtkWlanNativeIf::getCHANNEL(apple80211_channel_data *d) {
    nativeCall(ctl, 'S', 471);
    if (!d) return kIOReturnBadArgument;
    mtk_link_info li;
    if (!linkUp() || ops->v2.v1.get_link_info(core, &li) != 0 || !li.up) return kNoChannel;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 1);
    store<uint32_t>(d, 8, li.channel);
    store<uint32_t>(d, 12, linkChannelFlags(li));
    return kIOReturnSuccess;
}

// [data+4] = stored power-save mode; never configured here, so 0
IOReturn MtkWlanNativeIf::getPOWERSAVE(apple80211_powersave_data *d) {
    nativeCall(ctl, 'S', 472);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 0);
    return kIOReturnSuccess;
}

// [data+8] = current rate in Mb/s; not associated -> not-associated error
IOReturn MtkWlanNativeIf::getRATE(apple80211_rate_data *d) {
    nativeCall(ctl, 'S', 474);
    if (!d) return kIOReturnBadArgument;
    mtk_link_info li;
    if (!linkUp() || ops->v2.v1.get_link_info(core, &li) != 0 || !li.up) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 1);
    mtk_rate_info r;
    const bool haveRate = rateInfo(&r);
    if (haveRate && r.phy == MTK_PHY_EHT && (!r.from_txs || !r.tx_kbps)) return kIOReturnNotReady;
    store<uint32_t>(d, 8, haveRate ? r.tx_kbps / 1000 : (uint32_t)(li.speed / 1000000ull));
    return kIOReturnSuccess;
}

// AppleBCMWLANCore (25G241) reads the firmware's nrate: getGUARD_INTERVAL [+4] = ns (800 / 400) for HT/VHT; getMCS
// [+4] = the HT index (streams included) or the VHT MCS, nothing for legacy; getMCS_VHT for VHT only: [+4] MCS, [+8] NSS,
// [+0xc] width in MHz, [+0x10] guard interval in ns. All return success when associated.
IOReturn MtkWlanNativeIf::getGUARD_INTERVAL(apple80211_guard_interval_data *d) {
    nativeCall(ctl, 'S', 478);
    if (!d) return kIOReturnBadArgument;
    mtk_rate_info r;
    if (!rateInfo(&r)) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    if (r.phy == MTK_PHY_EHT && (!r.from_txs || !r.eht_gi_plus1 || r.eht_gi_plus1 > 3))
        return kIOReturnNotReady;
    store<uint32_t>(d, 4, r.phy == MTK_PHY_EHT ? 800u << (r.eht_gi_plus1 - 1) : r.short_gi ? 400u : 800u);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::getMCS(apple80211_mcs_data *d) {
    nativeCall(ctl, 'S', 479);
    if (!d) return kIOReturnBadArgument;
    mtk_rate_info r;
    if (!rateInfo(&r)) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    if (r.phy == MTK_PHY_EHT && !r.from_txs) return kIOReturnNotReady;
    if (r.phy == MTK_PHY_HT) store<uint32_t>(d, 4, (uint32_t)(r.mcs + 8 * (r.nss ? r.nss - 1 : 0)));
    else if (r.phy >= MTK_PHY_VHT) store<uint32_t>(d, 4, r.mcs);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::getMCS_VHT(apple80211_mcs_vht_data *d) {
    nativeCall(ctl, 'S', 482);
    if (!d) return kIOReturnBadArgument;
    mtk_rate_info r;
    if (!rateInfo(&r)) return kNotAssociated;
    store<uint32_t>(d, 0, 1);
    if (r.phy == MTK_PHY_EHT && !r.from_txs) return kIOReturnNotReady;
    if (r.phy == MTK_PHY_VHT || r.phy == MTK_PHY_HE || r.phy == MTK_PHY_EHT) {
        store<uint32_t>(d, 4, r.mcs);
        store<uint32_t>(d, 8, r.nss);
        store<uint32_t>(d, 0xc, r.bw_mhz);
        const uint32_t gi = r.eht_gi_plus1 && r.eht_gi_plus1 <= 3 ? 800u << (r.eht_gi_plus1 - 1) : 0;
        store<uint32_t>(d, 0x10, r.phy == MTK_PHY_EHT ? gi : r.short_gi ? 400u : 800u);
    }
    return kIOReturnSuccess;
}

// qword at +0 = 1 (version 1, mode word 0), then +4 |= APPLE80211_M_STA (1) when associated
IOReturn MtkWlanNativeIf::getOP_MODE(apple80211_opmode_data *d) {
    nativeCall(ctl, 'S', 475);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, linkUp() ? 1u : 0u);
    return kIOReturnSuccess;
}

// associated -> 0x30 bytes at +4 cleared, [+0] = 1, number of chains at +4, per-chain RSSI (four dwords) at +0xc, their
// average at +0x1c; not associated -> not-associated error. The core reports one combined value: chain 0, one chain.
IOReturn MtkWlanNativeIf::getRSSI(apple80211_rssi_data *d) {
    nativeCall(ctl, 'S', 476);
    if (!d) return kIOReturnBadArgument;
    mtk_status st;
    if (!linkUp() || ops->v2.get_status(core, &st) != 0 || !st.link_up) return kNotAssociated;
    bzero((uint8_t *)d + 4, 0x30);
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 1);
    store<int32_t>(d, 0xc, st.rssi);
    store<int32_t>(d, 0x1c, st.rssi);
    return kIOReturnSuccess;
}

// Apple forwards the notification to USB-related firmware iovars and returns 0 for chips without them; the MT7925 is on PCIe
IOReturn MtkWlanNativeIf::setUSB_HOST_NOTIFICATION(apple80211_usb_host_notification_data *) {
    nativeCall(ctl, 'S', 0x16b);
    return kIOReturnSuccess;
}

// the qword at +0 is stored by Apple's core as feature bits that gate firmware setup; recorded, returns 0
IOReturn MtkWlanNativeIf::setOS_FEATURE_FLAGS(apple80211_feature_flags *d) {
    nativeCall(ctl, 'S', 0x1d5);
    if (d) setProperty("MtkNativeOsFeatureFlags", load<uint64_t>(d, 0), 64);
    return kIOReturnSuccess;
}

// non-null argument -> 0, null -> kIOReturnError; nothing else is done
IOReturn MtkWlanNativeIf::setINFRA_ENUMERATED(apple80211_infra_enumerated *d) {
    nativeCall(ctl, 'S', 0x200);
    return d ? kIOReturnSuccess : kIOReturnError;
}

// The original V3 getter supports any thread. V7 may only run inside the
// provider's gate; when busy, the reply is formed without RF3 channel rows.
IOReturn MtkWlanNativeIf::fillChannelReply(void *data, unsigned slot) {
    if (!data) return kIOReturnBadArgument;
    if (!ops || !core) return kIOReturnNotReady;
    MtkNativeChannels::Snapshot snapshot = {};
    if (ops->get_channels(core, snapshot.legacy, sizeof(snapshot.legacy), &snapshot.legacyCount) ||
        snapshot.legacyCount > sizeof(snapshot.legacy)) snapshot.legacyCount = 0;
    Rf3Read status = Rf3Read::NoGate;
    const bool v7 = ops->v2.v1.version == MTK_CORE_API_V7 && ctl;
    if (v7 && ctl->tryRf3Snapshot(snapshot.six, status)) {
        if (!MtkNativeChannels::validRows(snapshot.six)) {
            if (status == Rf3Read::Ok && snapshot.six.count) status = Rf3Read::InvalidRows;
            snapshot.six.count = 0;
        }
    } else {
        snapshot.six = {};
    }
    if (slot == 530) MtkNativeChannels::wcl(*static_cast<MtkNativeChannels::WclInfo *>(data), snapshot);
    else if (slot == 483) MtkNativeChannels::native(*static_cast<MtkNativeChannels::NativeInfo *>(data), snapshot);
    else MtkNativeChannels::supported(*static_cast<MtkNativeChannels::SupportedInfo *>(data), snapshot);
    if (v7) {
        // 224 first reads hardware and interface tables, then WCL requests
        // its own table asynchronously. Accept a receipt only for data returned.
        if (slot == 496 || slot == 483 || slot == 530) {
            const unsigned cache = slot == 496 ? 0 : slot == 483 ? 1 : 2;
            const uint64_t key = snapshot.legacyCount ? MtkNativeChannels::tableKey(snapshot.six) : ~uint64_t(0);
            __atomic_store_n(&cacheReads[cache], key, __ATOMIC_RELEASE);
        }
        unsigned rows = snapshot.six.count;
        if (slot == 477 || slot == 496)
            rows = static_cast<MtkNativeChannels::SupportedInfo *>(data)->count - snapshot.legacyCount;
        ctl->noteRf3Reply(slot, status, snapshot.six.flags, rows);
    }
    return kIOReturnSuccess;
}

// A cache may have read a conservative reply outside the most recent
// country notification, including a read between two country changes.
bool MtkWlanNativeIf::hasStaleChannelReceipt() const {
    for (const auto &read : cacheReads) {
        const uint64_t key = __atomic_load_n(&read, __ATOMIC_ACQUIRE);
        if (key && key != dispatchedTable) return true;
    }
    return false;
}

void MtkWlanNativeIf::armCountryRefresh() {
    if (!countryTimer || countryArmed || !ctl) return;
    if (!ctl->requestedCountry() && !ctl->hasBootCountry()) return;
    if (!awaitingCaches && ctl->requestedCountry() == lastCountryRequest && !hasStaleChannelReceipt()) {
        if (!rf3ReadyCountdown) return;
        if (rf3ReadyCountdown > 1) { --rf3ReadyCountdown; return; }
    }
    countryArmed = countryTimer->setTimeoutMS(1) == kIOReturnSuccess;
    if (countryArmed && rf3ReadyCountdown) rf3ReadyCountdown = 8;
}

void MtkWlanNativeIf::countryRefresh(OSObject *owner, IOTimerEventSource *timer) {
    auto *station = static_cast<MtkWlanNativeIf *>(owner);
    if (station->bound && station->countryTimer == timer && station->queued &&
        station->queued == (IOWorkLoop *)station->getWorkQueue() &&
        station->queued->inGate() && !station->queued->onThread() &&
        station->coreLoop && !station->coreLoop->inGate())
        station->refreshCountry();
    station->countryArmed = false;
}

void MtkWlanNativeIf::refreshCountry() {
    const uint16_t requested = ctl->requestedCountry();
    const bool boot = ctl->hasBootCountry();
    if (!requested && !boot) return;
    const uint8_t cc[] = {uint8_t(requested >> 8), uint8_t(requested)};
    const bool named = MtkNativeChannels::named(cc);
    mtk_rf3_channels six = {};
    Rf3Read status;
    // A busy gate during a withdrawal cannot keep previously permitted rows.
    // A busy gate while observing a named, unchanged region may be retried.
    const bool readable = ctl->tryRf3Snapshot(six, status);
    if (!readable && boot && status == Rf3Read::Busy) return;
    if (!readable && !boot && named && (dispatchedTable == MtkNativeChannels::unknownTable ||
        uint16_t(dispatchedTable >> 8) == requested)) return;
    if (ctl->requestedCountry() != requested) return;
    if (!readable) six = {};
    if (!MtkNativeChannels::validRows(six)) six.count = 0;
    const uint64_t key = MtkNativeChannels::tableKey(six);
    // Intermediate XZ on an actual change clears previously permitted rows.
    // Delay the visible named country until its declared domain is current.
    const bool final = boot || !named || (MtkNativeChannels::currentCountry(six) &&
                                  six.country[0] == cc[0] && six.country[1] == cc[1]);
    // The core can lose or recover HW_READY without changing the OS country.
    // A boot-selected region also needs observation before the first OS setter
    // and when that setter names a country that would have no RF3 channels.
    if (final && (readable || !named || boot))
        rf3ReadyCountdown = boot || (named && requested != 0x434e && (six.count || !(six.flags & MTK_RF3_HW_READY))) ? 8 : 0;
    if (key != dispatchedTable || (awaitingCaches ? !cacheWait : hasStaleChannelReceipt())) {
        for (auto &receipt : cacheReads) __atomic_store_n(&receipt, uint64_t(0), __ATOMIC_RELEASE);
        lastCountryRequest = 0xffff; // require notification even when no OS setter arrived
        dispatchedTable = key;
        awaitingCaches = true;
        cacheWait = 8;
        postMessage(224, nullptr, 0, true);  // CHANNEL_SPEC_QUERY_COMPLETED
        return;
    }
    if (awaitingCaches) {
        for (unsigned i = 0; i < 3; ++i) {
            const uint64_t receipt = __atomic_load_n(&cacheReads[i], __ATOMIC_ACQUIRE);
            // The two synchronous IOCTLs may be handled inside the Family.
            // The asynchronous WCL completion must actually consume its table.
            if (receipt != key && (i == 2 || receipt != 0)) {
                --cacheWait;
                return;
            }
        }
        awaitingCaches = false;
    }
    if (final && lastCountryRequest != requested && ctl->requestedCountry() == requested) {
        const bool notify = !boot || lastCountryRequest == 0xffff;
        lastCountryRequest = requested;
        if (notify) postMessage(11, nullptr, 0, false);  // COUNTRY_CODE_CHANGED: refresh IORegistry after WCL
    }
}

IOReturn MtkWlanNativeIf::getSUPPORTED_CHANNELS(apple80211_sup_channel_data *d) {
    nativeTryCall('S', 477);
    return fillChannelReply(d, 477);
}

IOReturn MtkWlanNativeIf::getHW_SUPPORTED_CHANNELS(apple80211_sup_channel_data *d) {
    nativeTryCall('S', 496);
    return fillChannelReply(d, 496);
}

IOReturn MtkWlanNativeIf::getWCL_CHANNELS_INFO(apple80211ChannelInfo *d) {
    nativeTryCall('S', 530);
    if (!ops || ops->v2.v1.version != MTK_CORE_API_V7) return kIOReturnUnsupported;
    return fillChannelReply(d, 530);
}

// t3 (2026-11-07): the commonly-asked apple80211 commands the probe gate now lets
// through. Layouts from itlwm's apple80211_ioctl.h; caller buffer sizes read from
// IO80211Family (getNSS 8 B, getCHANNELS_INFO 0x2720 B) - writes stay far inside.
IOReturn MtkWlanNativeIf::getNSS(apple80211_nss_data *d) {
    nativeCall(ctl, 'S', 510);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);        // version
    store<uint8_t>(d, 4, 2);        // 2 spatial streams (HE 2x2 160 MHz)
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::getCHANNELS_INFO(apple80211_channels_info *d) {
    nativeTryCall('S', 483);
    if (ops && ops->v2.v1.version == MTK_CORE_API_V7)
        return fillChannelReply(d, 483);
    // Preserve the exact response returned by 4900 with V3..V6 cores.
    if (!d) return kIOReturnBadArgument;
    static const uint8_t chans[] = {1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165};
    const unsigned n = (unsigned)(sizeof(chans) / sizeof(chans[0]));
    store<uint32_t>(d, 0, 1);       // version
    store<uint32_t>(d, 4, 0);       // unk1
    store<uint16_t>(d, 8, (uint16_t)n);
    for (unsigned i = 0; i < n; i++)
        store<uint16_t>(d, 10 + 2 * i, (uint16_t)((chans[i] << 2) | 0));  // chan_spec, 20 MHz
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::setPM_MODE(apple80211_pm_mode *) {
    nativeCall(ctl, 'S', 587);
    return kIOReturnSuccess;        // accepted; the core owns power management
}

IOReturn MtkWlanNativeIf::setROAM_PROFILE(apple80211_roam_profile_all_bands *d) {
    nativeCall(ctl, 'S', 564);
    // #4 (2026-11-07): the Family/airportd hands down its roam profile (buffer 0x180
    // per the caller); publish the first two band_data triggers and the first
    // profile's delta for the core to consume ahead of its roam pass.
    if (d) {
        // apple80211_roam_profile_band_data is 76 bytes: version/flags/profile_cnt +
        // 4 packed apple80211_roam_profile; profile: flags0 trigger1 rssi_lower2
        // rssi_boost_delta3 rssi_boost_thresh4 delta5.
        const uint8_t *b = (const uint8_t *)d;
        auto trig = [&](size_t off) -> int { int v = b[off + 12 + 1]; return (v <= 0 || v == 0xff) ? 0 : v; };
        int t5 = trig(0), t24 = trig(76), dl = 0;
        int dv = b[0 + 12 + 5];
        if (dv > 0 && dv != 0xff) dl = dv;
        if (t5 || t24 || dl) {
            OSDictionary *adv = OSDictionary::withCapacity(3);
            if (adv) {
                if (t5) adv->setObject("t5", OSNumber::withNumber((uint32_t)t5, 32));
                if (t24) adv->setObject("t24", OSNumber::withNumber((uint32_t)t24, 32));
                if (dl) adv->setObject("delta", OSNumber::withNumber((uint32_t)dl, 32));
                if (ctl && ctl->coreService()) ctl->coreService()->setProperty("MtkRoamAdvise", adv);
                adv->release();
                if ((miscTraced++ & 7) == 0) nativeTrace(ctl, "roam:advise t5=%d t24=%d delta=%d", t5, t24, dl);
            }
        }
    }
    return kIOReturnSuccess;        // accepted; the core applies the advice
}

IOReturn MtkWlanNativeIf::setWCL_ROAM_PROFILE_CONFIG(apple80211_roam_profile_config *) {
    nativeCall(ctl, 'S', 596);
    return kIOReturnSuccess;
}

// t4 (B-3, 2026-11-07): BT/Wi-Fi coexistence. Linux mt76 has no driver-side coex for
// MT7927 (firmware/PTA handles it), but macOS asks BTCOEX via IO80211. Reporting a
// versioned (mostly-zero) profile plus accepting the setters lets the Family treat
// the card as BT-coexistence-capable, which improves 2.4G + BT concurrency; the chip
// itself still arbitrates via its own antenna/PTA path. Size for getBTCOEX_PROFILE
// read from IO80211Family caller (0x38).
IOReturn MtkWlanNativeIf::getBTCOEX_PROFILE(apple80211_btcoex_profile *d) {
    nativeCall(ctl, 'S', 497);
    if (!d) return kIOReturnBadArgument;
    bzero(d, 0x38);
    store<uint32_t>(d, 0, 1);        // version
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::setBTCOEX_PROFILE(apple80211_btcoex_profile *) {
    nativeCall(ctl, 'S', 574);
    return kIOReturnSuccess;        // accepted; firmware/PTA owns arbitration
}

IOReturn MtkWlanNativeIf::setBTCOEX_PROFILE_ACTIVE(apple80211_btcoex_profile_active_data *) {
    nativeCall(ctl, 'S', 575);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::setBTCOEX_2G_CHAIN_DISABLE(apple80211_btcoex_2g_chain_disable *) {
    nativeCall(ctl, 'S', 577);
    return kIOReturnSuccess;        // accept; do not actually disable a chain
}

IOReturn MtkWlanNativeIf::setBTCOEX_EXT_PROFILE(apple80211_btcoex_ext_profile *) {
    nativeCall(ctl, 'S', 664);
    return kIOReturnSuccess;
}

// t4 (#1): remaining getters the Family/airportd ask for that we don't model.
// Writing only a sane version header keeps them non-unsupported without touching
// layouts we haven't fully mapped (no buffer overrun: single u32 at offset 0).
static inline IOReturn acceptedVersion(void *d) {
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::getBTCOEX_PROFILE_ACTIVE(apple80211_btcoex_profile_active_data *d) {
    nativeCall(ctl, 'S', 498);
    return acceptedVersion(d);
}
IOReturn MtkWlanNativeIf::getBEACON_INFO(apple80211_beacon_info_t *d) {
    nativeCall(ctl, 'S', 508);
    if (!d) return kIOReturnBadArgument;
    return coreLoop ? coreLoop->runAction(gatedBeaconInfo, this, d) : kIOReturnNotReady;
}
IOReturn MtkWlanNativeIf::gatedBeaconInfo(OSObject *owner, void *out, void *, void *, void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf, owner);
    if (!self || !self->ctl || !self->core) return kIOReturnNotReady;
    IOService *provider = self->ctl->coreService();
    return provider ? provider->callPlatformFunction(MTK_CORE_HOME_BEACON_INFO_V1, false,
                                                      out, nullptr, nullptr, nullptr) : kIOReturnNotReady;
}
IOReturn MtkWlanNativeIf::getBTCOEX_2G_CHAIN_DISABLE(apple80211_btcoex_2g_chain_disable *d) {
    nativeCall(ctl, 'S', 502);
    return acceptedVersion(d);
}
IOReturn MtkWlanNativeIf::getBSS_BLACKLIST(bss_blacklist *d) {
    nativeCall(ctl, 'S', 514);
    return acceptedVersion(d);
}
IOReturn MtkWlanNativeIf::getTXRX_CHAIN_INFO(apple80211_txrx_chain_info *d) {
    nativeCall(ctl, 'S', 515);
    return acceptedVersion(d);
}
IOReturn MtkWlanNativeIf::getSLOW_WIFI_FEATURE_ENABLED(apple80211_slow_wifi_feature_enabled *d) {
    nativeCall(ctl, 'S', 521);
    return acceptedVersion(d);
}
IOReturn MtkWlanNativeIf::getWCL_FW_HOT_CHANNELS(apple80211_fw_hot_channels *d) {
    nativeCall(ctl, 'S', 524);
    return acceptedVersion(d);
}

// Slot 470 on 25G241: setMacAddress(mloAddrArray&). The Family's IO80211MacAddressAgent builds the array on its stack
// (link i = the address with byte 5 + i; the first six bytes are the address, which is what laobamac's Tahoe front end
// reads too) and applies the address to the BSD interface only when this returns 0 (setLinkLayerAddress, message 0x3b,
// the IOMACAddress property). The core re-registers its firmware station interface with the address, synchronously on
// its gate, so the private address macOS picks per network is the one the hardware accepts unicast for (I-058: it
// associated and DHCP never saw a reply while this refused and the firmware kept the factory address).
IOReturn MtkWlanNativeIf::setMacAddress(mloAddrArray &addresses) {
    nativeCall(ctl, 'S', 470);
    uint8_t m[6];
    memcpy(m, &addresses, 6);
    if ((m[0] & 1) || !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) {
        nativeTrace(ctl, "if:setMacAddress %02x:%02x:%02x:%02x:%02x:%02x refused (not unicast)", m[0], m[1], m[2], m[3], m[4], m[5]);
        return kIOReturnBadArgument;
    }
    if (!ops4 || !ops4->set_mac || !coreLoop) return kIOReturnNotReady;
    int rc = -2;
    if (coreLoop->runAction(gatedSetMac, this, m, &rc) != kIOReturnSuccess) rc = -2;
    nativeTrace(ctl, "if:setMacAddress %02x:%02x:%02x:%02x:%02x:%02x -> %d", m[0], m[1], m[2], m[3], m[4], m[5], rc);
    if (rc == 0) memcpy(curMac, m, 6);
    // WCLJoinManager issues 0x170 before every join and tolerates success and NotPermitted (an address not applied), nothing else
    return rc == 0 ? kIOReturnSuccess : rc == -1 ? kIOReturnBadArgument : kIOReturnNotPermitted;
}

IOReturn MtkWlanNativeIf::gatedSetMac(OSObject *owner, void *mac, void *rc, void *, void *) {
    MtkWlanNativeIf *self = OSDynamicCast(MtkWlanNativeIf, owner);
    if (!self || !self->ops4 || !self->core) { *(int *)rc = -2; return kIOReturnSuccess; }
    *(int *)rc = self->ops4->set_mac(self->core, (const uint8_t *)mac);
    return kIOReturnSuccess;
}

// ---- stage C: scan requests and scan-result events ---------------------------------------------------------------------------
//
// The Family is event driven: setWCL_SCAN_REQ returns at once and the results arrive as messages posted through
// IO80211Controller::postMessage. On 25G241 (WCLMngFrameRouter::scanResultEventHandler -> WCLScanCacheStore::updateOrAddBeacon
// -> IO80211BSSBeacon::setBeaconDataFromMsg): one 0xc9 event per BSS, message = header + information elements, the IEs at
// +0x44. Header: +0 u32 ie_len, +4 u16 channel spec (d11ac: bits 0-7 center channel, 8-10 control sideband, 0x1000/0x1800/0x2000 = 20/40/80 MHz, 0xc000 = 5 GHz; MtkChanspec.h), +6 ssid[32],
// +0x26 ssid_len, +0x27 channel, +0x29 bssid[6], +0x30 s32 rssi, +0x34 s16 noise, +0x36 s16 SNR, +0x38 u16 interval, +0x3a u16
// capability, +0x3c u32 (new on 25G241, read only when flag bit 18 is set: left 0), +0x40 u32 flags (2 when SSID metadata is present, 0x80 from a
// beacon rather than a probe response, 0x4000 rssi valid). 24H32 had the flags at +0x3c and the IEs at +0x40 (itlmt7925Native).
// Then 0xed, scan done, a 4-byte status (0 = ok), which WCLScanManager::scanDoneEventHandler ends the request with.
#include "MtkWclCurrentPhy.hpp"
#include "MtkWclSsid.hpp"
namespace {
const uint32_t kEventScanResult = 0xc9, kEventScanDone = 0xed, kBeaconHeader = 0x44;   // == MtkWlanNativeIf::kBeaconHeader
constexpr uint32_t kScanResultMaxAgeMs = 300000; // Match the core's five-minute BSS cache.
void buildBeacon(uint8_t *m, const mtk_bss_info &b, uint64_t association, int32_t noiseDbm = 0,
                 const uint8_t *ssidOverride = nullptr, uint8_t ssidOverrideLen = 0) {
    const uint32_t ieLen = b.ie_len > MTK_BSS_IE_MAX ? MTK_BSS_IE_MAX : b.ie_len;
    const bool repaired = mtkWclSsid::usable(ssidOverride, ssidOverrideLen);
    const uint8_t *ssid = repaired ? ssidOverride : b.ssid;
    const uint8_t ssidLen = repaired ? ssidOverrideLen : (b.ssid_len > 32 ? 32 : b.ssid_len);
    bzero(m, kBeaconHeader);
    const size_t published = mtkWclPhy::copy(m + kBeaconHeader, b.ie, ieLen, association);
    store<uint32_t>(m, 0, uint32_t(published));
    store<uint16_t>(m, 4, b.rf_band == 3 ? mtkSixChanspec(b.channel,b.six_width,b.six_center) : mtkChanspec(b.channel, b.ie, ieLen));
    memcpy(m + 6, ssid, ssidLen);
    m[0x26] = ssidLen;
    m[0x27] = b.channel;
    memcpy(m + 0x29, b.bssid, 6);
    store<int32_t>(m, 0x30, b.rssi);
    store<uint16_t>(m, 0x38, b.beacon_interval);
    store<uint16_t>(m, 0x3a, b.capability);
    store<uint32_t>(m, 0x40, (ssidLen ? 2u : 0u) | (b.probe_resp ? 0u : 0x80u) | (b.rssi ? 0x4000u : 0u));
    if (noiseDbm < 0) {
        store<int16_t>(m, 0x34, static_cast<int16_t>(noiseDbm));
        store<uint32_t>(m, 0x40, load<uint32_t>(m, 0x40) | 0x1000u);
    }
}
} // namespace

IOReturn MtkWlanNativeIf::postEvent(uint32_t code, void *data, unsigned long length) {
    nativeCall(ctl, 'P', code);
    return ctl ? ctl->postMessage(this, code, data, length, true) : kIOReturnNotReady;
}

#include "MtkPartialRequest.hpp"
#include "MtkNativeNamedScan.hpp"

struct NativeScanCall {
    const uint8_t *request;
    MtkNativeScanShape shape;
    int rc = -2;
    uint64_t serial = 0, receipt = 0;
    mtk_scan_channel_set filter{};
    bool filtered = false;
    char info[288] = {}, partialInfo[272] = {};
    bool allowPartial = false, rnr = false;
    uint64_t ticket = 0;
    unsigned namedBand = 0;
    mtk_bss_info directedBss{};
};

bool MtkWlanNativeIf::freshDirectedBss(const uint8_t *request, const MtkNativeScanShape &shape, mtk_bss_info &best) {
    if (!ctl || !ops || !core) return false;
    const MtkNativeSixDirected six(request, shape);
    const bool legacy = shape.legacyDirected;
    const uint8_t *name = legacy ? request + 0x20 : six.ssid;
    const uint8_t nameLength = legacy ? uint8_t(shape.ssid) : six.length;
    if (!(legacy || six.channels) || !mtkWclSsid::usable(name, nameLength)) return false;
    mtk_scan_channel_set legacyAllowed{};
    uint64_t sixAllowed = 0;
    if (legacy) {
        uint8_t advertised[64];
        uint32_t count = 0;
        if (ops->get_channels(core, advertised, sizeof(advertised), &count) || !count || count > sizeof(advertised))
            return false;
        for (unsigned i = 0; i < count; ++i)
            mtk_scan_add(&legacyAllowed, advertised[i] <= 14 ? 1 : 2, advertised[i]);
    } else {
        mtk_rf3_channels rf3{};
        Rf3Read status;
        if (!ctl->tryRf3Snapshot(rf3, status) || status != Rf3Read::Ok ||
            !MtkNativeChannels::validRows(rf3)) return false;
        for (unsigned i = 0; i < rf3.count; ++i) sixAllowed |= uint64_t(1) << (rf3.channels[i].primary / 4);
        if (!(sixAllowed & six.channels)) return false;
    }

    // Bound this work on the core gate. Larger tables and an ambiguous name
    // stay on the firmware scan path.
    mtk_status radio{};
    if (ops->v2.get_status(core, &radio) || radio.bss_count > 32) return false;
    for (uint32_t i = 0; i < radio.bss_count; ++i) {
        mtk_bss_info bss{};
        if (ops->get_bss(core, i, &bss)) return false;
        const bool requested = legacy ? mtk_scan_has(&shape.channelSet, bss.rf_band, bss.channel) :
            bss.rf_band == 3 && six.contains(bss.channel) && six.matchesPeer(bss.bssid);
        if (!requested || bss.ssid_len != nameLength || memcmp(bss.ssid, name, nameLength)) continue;
        const bool permitted = legacy ? mtk_scan_has(&legacyAllowed, bss.rf_band, bss.channel) :
            (sixAllowed & (uint64_t(1) << (bss.channel / 4))) != 0;
        if (!permitted) return false;
        if (best.channel || bss.probe_resp || bss.age_ms > 30000 || !(bss.flags & MTK_BSS_JOINABLE) ||
            bss.ie_len > sizeof(bss.ie)) return false;
        const bool broadcast = legacy ? mtkWclSsid::matchesBeaconName(name, nameLength, bss.ie, bss.ie_len) :
            six.nameIsBroadcast(bss.ie, bss.ie_len);
        if (!broadcast) return false;
        best = bss;
    }
    return best.channel != 0;
}

bool MtkWlanNativeIf::advertisedScanNames(const uint8_t *request, unsigned count) {
    uint32_t pending = 0;
    for (unsigned i = 0; i < count; ++i)
        if (MtkNativeScanShape::word(request + 0x1320 + 56 * i)) pending |= 1u << i;
    if (!pending) return true;
    mtk_status status{};
    if (ops->v2.get_status(core, &status) || status.bss_count > 32) return false;
    for (uint32_t i = 0; i < status.bss_count && pending; ++i) {
        mtk_bss_info bss{};
        if (ops->get_bss(core, i, &bss)) return false;
        if (bss.probe_resp || bss.age_ms > 30000 || bss.ie_len > sizeof(bss.ie) ||
            !mtkWclSsid::matchesBeaconName(bss.ssid, bss.ssid_len, bss.ie, bss.ie_len)) continue;
        for (unsigned j = 0; j < count; ++j) {
            const uint32_t bit = 1u << j;
            if (!(pending & bit)) continue;
            const uint8_t *entry = request + 0x1320 + 56 * j;
            if (bss.ssid_len == MtkNativeScanShape::word(entry) && !memcmp(bss.ssid, entry + 4, bss.ssid_len))
                pending &= ~bit;
        }
    }
    return !pending;
}

IOReturn MtkWlanNativeIf::gatedScan(OSObject *owner, void *arg, void *, void *, void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf, owner);
    auto &call = *static_cast<NativeScanCall *>(arg);
    if (!self || !self->ops || !self->core) return kIOReturnNotReady;
    if (!self->scanCurrent(call.serial)) return kIOReturnNotReady;
    if (call.allowPartial && self->freshDirectedBss(call.request, call.shape, call.directedBss)) {
        call.rc = 0;
        self->lastScanShape = call.shape;
        snprintf(call.info, sizeof(call.info), "id %u type %u channels %u ssidLen %u list %u bssid %u options %x broadcast cache",
                 call.shape.id, call.shape.type, call.shape.channels, call.shape.ssid, call.shape.list,
                 unsigned(call.shape.target), call.shape.options);
        return kIOReturnSuccess;
    }
    call.directedBss.channel = 0;
    const auto repeatScan = self->ctl ? self->ctl->repeatScanOps() : nullptr;
    if (!repeatScan) {
        call.rc = self->ops->v2.scan(self->core);
        return kIOReturnSuccess;
    }
    const auto &shape = call.shape;
    const bool repeat = shape.repeats(self->lastScanShape);
    const auto subsetScan = self->ctl->subsetScanOps();
    const auto rnrSource = self->ctl->rnrSourceOps();
    const MtkPartialRequest group(call.request, shape);
    // A short regulatory-passive follow-up can wait for an ordinary scan to
    // complete. Let the core check the current radio and queue the exact rows.
    const bool passiveWhileBusy = !call.allowPartial && group.shortPassiveFollowup(shape);
    const bool legacySweep = shape.legacySweep && !group.invalid && (!shape.list || group.empty == 1);
    const bool reuseLegacy = call.allowPartial && legacySweep;
    call.rnr = shape.rnrResults || reuseLegacy;
    if ((shape.subset || reuseLegacy) && subsetScan) {
        ++self->scanSubsets;
        const uint64_t offered = subsetScan->check(self->core, &shape.channelSet, 0);
        if (offered && (!call.rnr || (rnrSource && rnrSource(self->core, &shape.channelSet, 0))) &&
            (!reuseLegacy || self->advertisedScanNames(call.request, shape.list))) {
            call.receipt = offered;
            call.filter = shape.channelSet;
            call.filtered = true;
        }
    }
    // No core request or callback is outstanding for a provisional cache hit.
    // The next service tick either consumes the same receipt or starts a scan.
    const auto *partialOps = group.passive ? self->ctl->passiveScanOps() : self->ctl->partialScanOps();
    bool regulatoryPassive = false;
    mtk_named_scan_request named{};
    const auto *namedOps = self->ctl->namedScanOps();
    if (call.allowPartial && !call.receipt && namedOps && (!call.rnr || rnrSource)) {
        call.namedBand = mtkNativeNamedScan(call.request, shape, named);
        if (call.namedBand && namedOps->submit(self->core, &named, &call.ticket))
            call.ticket = 0;
        if (call.ticket && call.rnr) call.filter = named.legacy;
    }
    const auto sixHomeScan = self->ctl->sixHomeScanOps();
    if (!call.ticket && sixHomeScan && group.sixGroup && sixHomeScan(self->core, group.sixGroup, &call.ticket))
        call.ticket = 0;
    if (!call.allowPartial && legacySweep && group.eligible && !group.passive && rnrSource) {
        const auto queue = self->ctl->queuedActiveScanOps();
        if (queue && !queue(self->core, &group.channels, &call.ticket) && call.ticket) {
            call.rnr = true;
            call.filter = group.channels;
        }
    }
    if (!call.receipt && !call.ticket && (call.allowPartial || passiveWhileBusy) && group.eligible &&
        partialOps && (!call.rnr || rnrSource)) {
        if (partialOps->submit(self->core, &group.channels, &call.ticket)) call.ticket = 0;
        // WCL requests RNR source BSS records. The core checks whether this
        // exact channel group requires a passive scan.
        if (!call.ticket && !group.passive && call.rnr && group.empty) {
            const auto *restrictedOps = self->ctl->restrictedScanOps();
            if (restrictedOps && !restrictedOps->submit(self->core, &group.channels, &call.ticket))
                regulatoryPassive = call.ticket != 0;
            else call.ticket = 0;
        }
        if (call.ticket) call.filter = group.channels;
    }
    if (call.receipt || call.ticket) call.rc = 0;
    else call.rc = repeat ? repeatScan(self->core) : self->ops->v2.scan(self->core);
    snprintf(call.partialInfo, sizeof(call.partialInfo), "empty %u named %u invalid %u eligible %u partial %u noActive %u regulatoryPassive %u sixGroup %u namedBand %u passiveWhileBusy %u",
             group.empty, group.named, group.invalid, unsigned(group.eligible), unsigned(call.ticket != 0),
             group.noActive, unsigned(regulatoryPassive), unsigned(group.sixGroup != 0), call.namedBand,
             unsigned(passiveWhileBusy));
    // Raw public channel specifications only; do not copy target addresses or names.
    unsigned used = (unsigned)strlen(call.partialInfo);
    for (unsigned i = 0; i < shape.channels && i < 3; ++i) {
        const uint8_t *row = call.request + 0x58 + 12 * i;
        const int written = snprintf(call.partialInfo + used, sizeof(call.partialInfo) - used,
            " row%u %u/%u/%x", i, MtkNativeScanShape::word(row), MtkNativeScanShape::word(row + 4),
            MtkNativeScanShape::word(row + 8));
        if (written < 0 || unsigned(written) >= sizeof(call.partialInfo) - used) break;
        used += unsigned(written);
    }
    self->lastScanShape = call.rc == 0 ? shape : MtkNativeScanShape{};
    ++self->scanShapeCalls;
    self->scanWildcards += shape.wildcard;
    self->scanRepeats += repeat;
    snprintf(call.info, sizeof(call.info),
             "id %u type %u channels %u ssidLen %u list %u bssid %u wildcard %u repeat %u calls %u wildcards %u repeats %u pass %u decoded %u rowHash %08x rowFlags %x apMode %u options %x tail %x subsets %u offered %u",
             shape.id, shape.type, shape.channels, shape.ssid, shape.list, unsigned(shape.target),
             unsigned(shape.wildcard), unsigned(repeat), self->scanShapeCalls, self->scanWildcards,
             self->scanRepeats, shape.pass, unsigned(shape.decoded), shape.channelFingerprint,
             shape.channelFlags, shape.apMode, shape.options, shape.tail, self->scanSubsets, unsigned(!!call.receipt));
    return kIOReturnSuccess;
}

// the cached BSS table, best first, copied under the core gate into bssSnap; *count = entries copied
IOReturn MtkWlanNativeIf::gatedSnapBss(OSObject *owner, void *count, void *, void *, void *) {
    MtkWlanNativeIf *self = OSDynamicCast(MtkWlanNativeIf, owner);
    uint32_t n = 0;
    if (self && self->ops && self->core && self->bssSnap)
        while (n < kBssSnap && self->ops->get_bss(self->core, n, &self->bssSnap[n]) == 0) n++;
    *(uint32_t *)count = n;
    return kIOReturnSuccess;
}

// apple80211ScanRequest (the part AppleBCMWLANCore's handler reads, unchanged since 24H32): +0x1c u32 ssid_len, +0x20 ssid[32].
// Recognized channel-specific requests may get a scoped firmware ticket.
// The original wildcard scan and cached replies handle remaining callers.
IOReturn MtkWlanNativeIf::setWCL_SCAN_REQ(apple80211ScanRequest *d) {
    nativeCall(ctl, 'S', 603);
    if (!d) return kIOReturnBadArgument;
    if (!bound || !ops || !core || !coreLoop) return kIOReturnNotReady;
    uint32_t ssidLen = load<uint32_t>(d, 0x1c);
    if (ssidLen > 32) return kIOReturnBadArgument;
    const auto *request = reinterpret_cast<const uint8_t *>(d);
    NativeScanCall call{request, MtkNativeScanShape(request)};
    IOLockLock(lock);
    if (scanSubmitting || partialTicket) {
        IOLockUnlock(lock);
        return kIOReturnBusy;
    }
    // A repeated full-domain request can use this serial. WCL also submits
    // zero-length SSIDs with channel rows, a BSSID, or alternate SSIDs.
    if (scanActive && !scanDeliverNow && call.shape.repeats(activeScanShape)) {
        ++scansRequested;
        ++scansCoalesced;
        const uint64_t serial = scanSerial;
        IOLockUnlock(lock);
        setProperty("MtkNativeScanRequestSerial", serial, 64);
        setProperty("MtkNativeScanCoalesced", scansCoalesced);
        return kIOReturnSuccess;
    }
    call.allowPartial = !scanActive;
    call.serial = ++scanSerial;
    activeScanShape = call.shape;
    scanReceipt = 0;
    scanFiltered = false;
    scanSubmitting = true;
    scanSsidLen = (uint8_t)ssidLen;
    memcpy(scanSsid, (const uint8_t *)d + 0x20, ssidLen);
    scanDone = false;
    scanDirectedCached = false;
    scanActive = true;
    scanDeliverNow = false;
    scanPolls = 0;
    scansRequested++;
    IOLockUnlock(lock);
    setProperty("MtkNativeScanRequestSerial", call.serial, 64);
    if (coreLoop->runAction(gatedScan, this, &call) != kIOReturnSuccess) call.rc = -2;
    const int rc = call.rc;
    IOLockLock(lock);
    const bool current = scanSerial == call.serial;
    if (current) {
        partialTicket = call.ticket;
        scanRnr = call.rnr;
        scanReceipt = call.receipt;
        scanFilter = call.filter;
        scanFiltered = call.filtered;
        if (call.directedBss.channel) {
            scanDirectedBss = call.directedBss;
            scanDirectedCached = true;
        }
        scanDeliverNow = rc != 0;
        scanSubmitting = false;
    }
    IOLockUnlock(lock);
    if (!current && call.ticket && call.namedBand)
        coreLoop->runAction(gatedAbandonNamedScan, this, &call.ticket);
    if (call.info[0]) setProperty("MtkNativeScanShape", call.info);
    if (call.partialInfo[0]) setProperty("MtkNativePartialShape", call.partialInfo);
    if (scanTraced++ < 6) nativeTrace(ctl, "scan:request rc=%d ssidLen=%u", rc, ssidLen);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::gatedAbandonNamedScan(OSObject *owner, void *arg, void *, void *, void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf, owner);
    if (!self || !self->core || !self->ctl) return kIOReturnNotReady;
    const auto *ops = self->ctl->namedScanOps();
    if (ops) ops->abandon(self->core, *static_cast<uint64_t *>(arg));
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::setWCL_SCAN_ABORT(void *) {
    nativeCall(ctl, 'S', 598);
    IOLockLock(lock);
    bool was = scanActive;
    uint64_t ticket = partialTicket;
    ++scanSerial;
    partialTicket = 0;
    scanReceipt = 0;
    scanSubmitting = false;
    scanFiltered = false;
    scanDirectedCached = false;
    scanActive = false;
    scanDeliverNow = false;
    IOLockUnlock(lock);
    if (coreLoop && ticket) coreLoop->runAction(gatedAbandonNamedScan, this, &ticket);
    if (was) {
        uint32_t status = 0;
        postEvent(kEventScanDone, &status, sizeof(status));
    }
    return kIOReturnSuccess;
}

// every 10 ms on the work queue: a finished (or refused, or timed out) scan is delivered from here
void MtkWlanNativeIf::serviceScan() {
    // The deployed d45 reports availability once, on its first scan-service tick.
    static bool didAnnounce = false;
    if (!didAnnounce) {
        didAnnounce = true;
        uint32_t reset = 1;
        uint32_t available[0xf8 / sizeof(uint32_t)] = {};
        available[0] = 3;
        available[2] = 1;
        available[4] = 0xe0821803u;
        postEvent(49, &reset, sizeof(reset));           // APPLE80211_M_RESET_INTERFACE
        postEvent(55, available, sizeof(available));    // APPLE80211_M_DRIVER_AVAILABLE
    }
    if (servicePartialScan()) return;
    IOLockLock(lock);
    const uint64_t serial = scanSerial;
    if (scanActive && !scanSubmitting && scanDirectedCached && bssSnap) {
        bssSnap[0] = scanDirectedBss;
        scanDirectedCached = false;
        IOLockUnlock(lock);
        setProperty("MtkNativeScanDirectedCacheSerial", serial, 64);
        deliverScanResults(serial, 1, nullptr, 0, nullptr, 0);
        return;
    }
    const bool offered = scanActive && !scanSubmitting && scanReceipt;
    bool deliver = scanActive && !scanSubmitting && !offered &&
                   (scanDeliverNow || scanDone || ++scanPolls >= kScanTimeoutPolls);
    uint32_t status = 0;
    if (scanFiltered && deliver && (scanDeliverNow || !scanDone || scanStatus != 0))
        status = 1;
    const auto filter = scanFilter;
    const bool filtered = scanFiltered;
    uint8_t want[32], wantLen = scanSsidLen;
    memcpy(want, scanSsid, sizeof(want));
    IOLockUnlock(lock);
    uint32_t n = 0;
    if (offered) {
        // Checking the same full-sweep receipt and copying its BSS snapshot
        // happen under one core gate acquisition.
        uint64_t token = serial;
        if (!coreLoop || coreLoop->runAction(gatedDeliverSubset, this, &token, &n) != kIOReturnSuccess ||
            token != 0) return;
        deliver = true;
    } else if (deliver && !status && coreLoop && coreLoop->runAction(gatedSnapBss, this, &n) != kIOReturnSuccess) {
        n = 0;
    }
    if (deliver) deliverScanResults(serial, n, want, wantLen, filtered ? &filter : nullptr, status);
}

struct PartialScanPoll {
    uint64_t ticket;
    int status = -1;
    uint32_t count = 0;
    bool restarted = false;
};
IOReturn MtkWlanNativeIf::gatedPartialPoll(OSObject *owner,void *data,void *,void *,void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf,owner);
    auto &p = *static_cast<PartialScanPoll *>(data);
    if (!self || !self->core || !self->ctl || !self->bssSnap) return kIOReturnNotReady;
    const auto *ops=self->ctl->partialScanOps();
    if (!ops) return kIOReturnNotReady;
    p.status=ops->result(self->core,p.ticket);
    if (p.status == 1) {
        IOLockLock(self->lock);
        const bool current = self->scanActive && self->partialTicket == p.ticket;
        const auto rnr = self->ctl->rnrSourceOps();
        if (current && self->scanRnr && (!rnr || !rnr(self->core, &self->scanFilter, p.ticket))) {
            // The complete source RNR could not be returned. The partial
            // ticket owns no V2 callbacks; register one ordinary fresh scan.
            ++self->scanRnrMisses;
            self->partialTicket = 0;
            self->scanDone = false;
            const auto *fresh = self->ctl->subsetScanOps();
            self->scanDeliverNow = !fresh || fresh->fresh(self->core) != 0;
            self->scanFiltered = self->scanDeliverNow; // a refused fallback returns an error, not cached results
            self->scanPolls = 0;
            p.restarted = true;
        }
        IOLockUnlock(self->lock);
        if (!current || p.restarted) return kIOReturnSuccess;
    }
    if (p.status==1)
        while (p.count<kBssSnap && !ops->get_bss(self->core,p.ticket,p.count,&self->bssSnap[p.count])) ++p.count;
    return kIOReturnSuccess;
}

bool MtkWlanNativeIf::servicePartialScan() {
    IOLockLock(lock);
    PartialScanPoll p{partialTicket};
    const uint64_t serial = scanSerial;
    const bool active = scanActive && !scanSubmitting && p.ticket;
    const bool due = active && (++scanPolls % 5 == 0);
    const bool expired = active && scanPolls >= kScanTimeoutPolls;
    uint8_t want[32], wantLen = scanSsidLen;
    memcpy(want, scanSsid, sizeof(want));
    IOLockUnlock(lock);
    if (!active || !due) return active;
    if (!coreLoop || coreLoop->runAction(gatedPartialPoll, this, &p) != kIOReturnSuccess) p.status = -1;
    if (p.restarted || (!p.status && !expired)) return true;
    if (!p.status && expired && coreLoop) coreLoop->runAction(gatedAbandonNamedScan, this, &p.ticket);
    deliverScanResults(serial, p.status == 1 ? p.count : 0, want, wantLen, nullptr, p.status == 1 ? 0 : 1);
    return true;
}

bool MtkWlanNativeIf::scanCurrent(uint64_t serial) {
    IOLockLock(lock);
    const bool current = scanActive && scanSerial == serial;
    IOLockUnlock(lock);
    return current;
}

IOReturn MtkWlanNativeIf::gatedDeliverSubset(OSObject *owner, void *arg, void *count, void *, void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf, owner);
    auto &serial = *static_cast<uint64_t *>(arg);
    if (!self || !self->core || !self->ops || !self->ctl) return kIOReturnNotReady;
    IOLockLock(self->lock);
    if (!self->scanActive || self->scanSerial != serial || !self->scanReceipt) {
        IOLockUnlock(self->lock);
        return kIOReturnNotReady;
    }
    const auto serve = self->ctl->subsetScanOps();
    const auto source = self->ctl->rnrSourceOps();
    const bool intact = !self->scanRnr || (source && source(self->core, &self->scanFilter, 0));
    if (!intact) ++self->scanRnrMisses;
    const bool hit = intact && serve && serve->check(self->core, &self->scanFilter, self->scanReceipt);
    self->scanReceipt = 0;
    self->scanDone = false;
    if (!hit) {
        // core.scan only enqueues or attaches, never calls back inline.
        self->scanDeliverNow = !serve || serve->fresh(self->core) != 0;
        self->scanPolls = 0;
        IOLockUnlock(self->lock);
        return kIOReturnSuccess;
    }
    ++self->scanSubsetHits;
    const auto filter = self->scanFilter;
    IOLockUnlock(self->lock);
    uint32_t n = 0;
    while (self->bssSnap && n < kBssSnap && !serve->get_bss(self->core, &filter, n, &self->bssSnap[n])) ++n;
    *static_cast<uint32_t *>(count) = n;
    serial = 0;
    return kIOReturnSuccess;
}

void MtkWlanNativeIf::deliverScanResults(uint64_t serial, uint32_t n, const uint8_t *want, uint8_t wantLen,
                                         const mtk_scan_channel_set *filter, uint32_t status) {
    uint32_t posted = 0;
    uint32_t accepted[3] = {};
    for (uint32_t i = 0; i < n && beaconMsg; i++) {
        const mtk_bss_info &b = bssSnap[i];
        if (!scanCurrent(serial)) return;
        if (filter && !mtk_scan_has(filter, b.rf_band, b.channel)) continue;
        if (!b.channel || b.age_ms > kScanResultMaxAgeMs) continue;
        uint8_t linkedSsid[32] = {};
        uint8_t linkedSsidLen = 0;
        const bool repaired = mtkWclSsid::hidden(b.ssid, b.ssid_len) &&
            joinedSsidForBss(b.bssid, linkedSsid, linkedSsidLen) &&
            mtkWclSsid::verifiedBroadcastName(linkedSsid, linkedSsidLen, b.ie, b.ie_len, b.probe_resp);
        const uint8_t *publishedSsid = repaired ? linkedSsid : b.ssid;
        const uint8_t publishedSsidLen = repaired ? linkedSsidLen : b.ssid_len;
        if (wantLen && (publishedSsidLen != wantLen || memcmp(publishedSsid, want, wantLen))) continue;
        const uint64_t phy = ctl && ctl->associationPhy() ? ctl->associationPhy()(core, b.bssid) : 0;
        buildBeacon(beaconMsg, b, phy, 0, repaired ? linkedSsid : nullptr, repaired ? linkedSsidLen : 0);
        const IOReturn sent = postEvent(kEventScanResult, beaconMsg, kBeaconHeader + load<uint32_t>(beaconMsg, 0));
        if (sent == kIOReturnSuccess && b.rf_band >= 1 && b.rf_band <= 3)
            ++accepted[b.rf_band - 1];
        posted++;
    }
    IOLockLock(lock);
    if (!scanActive || scanSerial != serial) {
        IOLockUnlock(lock);
        return;
    }
    partialTicket = 0;
    scanActive = scanDeliverNow = false;
    IOLockUnlock(lock);
    const IOReturn done = postEvent(kEventScanDone, &status, sizeof(status));
    scansDelivered++;
    scanResultsPosted += posted;
    char s[224];
    snprintf(s, sizeof(s), "requests %u delivered %u coalesced %u results %u (last %u of %u cached) subsetHits %u rnrMisses %u serial %llu status %u done %x",
             scansRequested, scansDelivered, scansCoalesced, scanResultsPosted, posted, n, scanSubsetHits, scanRnrMisses,
             (unsigned long long)serial, status, (unsigned)done);
    setProperty("MtkNativeScan", s);
    char bands[96];
    snprintf(bands, sizeof(bands), "serial %llu accepted 2g %u 5g %u 6g %u",
             (unsigned long long)serial, accepted[0], accepted[1], accepted[2]);
    setProperty("MtkNativeScanBands", bands);
    if (scanTraced++ < 12) nativeTrace(ctl, "scan:delivered %u of %u", posted, n);
}

// ---- stage D: the Family drives the association ------------------------------------------------------------------------------
//
// WCLJoinManager::handleJoinRequest (25G241, same shape as 24H32) first GETs 0x1ab WCL_LOW_LATENCY_INFO (4 bytes, nonzero aborts
// the join), then SETs 0x1ba WCL_ASSOCIATE with an apple80211AssocCandidates: +0x1c u32 ssid_len, +0x20 ssid[32], an
// apple80211_key at +0x40 (+0x44 u32 key_len, +0x48 u32 cipher, +0x50 key[64]; AppleBCMWLANJoinAdapter::performJoin hands
// [candidates + 0x40] to setKey when the cipher is 6..8), auth at +0x10/+0x14/+0x18 (AppleBCMWLANCore::setWCL_ASSOCIATE). The
// result goes back as events: 0xd8 link status first (WCLNetManager::linkStatusInd: 16 bytes, bssid, +6 u8 up, +8 u32 reason;
// only this takes NetManager out of LINK_DOWN), then 0x4e (8 bytes, u32 status), 0xd3 auth/assoc complete (0x1c bytes),
// 0xd4 first beacon (0x14 bytes) and 0xd5 connect complete (0xa4 bytes); WCLJoinManager checks exactly those sizes. The
// Family's link-up then GETs 0x1b1 WCL_BSS_INFO (the current BSS as a 0xc9-style beacon message), 0x1cc WCL_EXTENDED_BSS_INFO
// (0x214 bytes on 25G241), 0x1b2 WCL_TRAFFIC_COUNTERS, and SETs 0x1f6, 0x1bb, 0x1b5, 0x1c6 LINK_STATE_UPDATE, 0x1bc
// LINK_UP_DONE, 0x1be. A link loss is 0xd8 with +6 = 0 and reason 1; the Family answers with 0x1a9 WCL_LEAVE_NETWORK.
// Event layouts and the sequence follow ga403wm itlmt7925Native (BSD-3-Clause-Clear, Copyright (c) 2026 thanhnndev and
// contributors), re-checked against the 25G241 handlers.
namespace {
const uint32_t kEventAssoc = 0x4e, kEventJoin = 0xd3, kEventFirstBeacon = 0xd4, kEventConnect = 0xd5, kEventLinkStatus = 0xd8;
const uint32_t kEventBeaconCounter = 0xaf;   // WCLNetManager::updateBeaconCounter: u32 beacons since the last report at +0x54
// WCLNetManager::handleLqmUpdate (event 0x27, exactly 0x1dc bytes): the Family's assoc timer declares "missed beacons" when
// neither of two timestamps moved for 60 s. This message refreshes both: the beacon one when +0x1d8, +0x1d9 and +0x30 are
// nonzero and the u32 beacon count at +0x28 is nonzero; the traffic one when +0x1d8, +0x1d9 are nonzero and the u32 at
// +0x1c exceeds the one at +0x14 or the u32 at +0x24 is nonzero. +0 nonzero makes the s32 at +4 the RSSI; +0x54 nonzero
// skips a callback whose contract is not read. Everything else is left zero (optional sections, each with its own flag).
const uint32_t kEventLqmUpdate = 0x27, kLqmSize = 0x1dc;
struct LqmObservation {
    mtk_link_tx_counts tx{};
    int32_t noiseDbm = 0;
    bool hasTx = false;
};
}

// Called on the core gate immediately after acceptance. A tick can finish
// the old association before it applies the newly requested switch.
void MtkWlanNativeIf::recordAcceptedJoin(const mtk_join_params &p) {
    IOLockLock(lock);
    wantSsidLen = p.ssid_len;
    memcpy(wantSsid, p.ssid, p.ssid_len);
    memcpy(wantBssid, p.bssid, 6);
    memcpy(joinBssid, p.bssid, 6);
    joinResult = MTK_JOIN_PENDING;
    joinDone = false;
    joinActive = true;
    joinPolls = 0;
    ++joinsRequested;
    IOLockUnlock(lock);
}

bool MtkWlanNativeIf::wantedPeer(const uint8_t bssid[6]) const {
    static const uint8_t any[6] = {};
    return !memcmp(wantBssid, any, 6) || (bssid && !memcmp(wantBssid, bssid, 6));
}

IOReturn MtkWlanNativeIf::gatedMenuSae(OSObject *owner, void *request, void *pt, void *rc, void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf,owner);
    const auto *menu = self && self->ctl ? self->ctl->menuSaeOps() : nullptr;
    const auto *params = static_cast<const mtk_join_params *>(request);
    int result = self && self->bound && self->core && menu ?
        menu->join(self->core,params,static_cast<const uint8_t *>(pt)) : -2;
    if (!result) self->recordAcceptedJoin(*params);
    *static_cast<int *>(rc) = result;
    return kIOReturnSuccess;
}

int MtkWlanNativeIf::joinMenuPassword(mtk_join_params &p, const uint8_t *password, unsigned length) {
    const auto *menu = ctl ? ctl->menuSaeOps() : nullptr;
    if (!menu) return -2;
    uint8_t pt[64] = {};
    int rc = -1;
    if (!menu->derive(pt,password,length,p.ssid,p.ssid_len) &&
        coreLoop->runAction(gatedMenuSae,this,&p,pt,&rc) != kIOReturnSuccess) rc = -2;
    volatile uint8_t *wipe = pt;
    for (unsigned i = 0; i < sizeof(pt); ++i) wipe[i] = 0;
    return rc;
}

IOReturn MtkWlanNativeIf::gatedJoin(OSObject *owner, void *params, void *rc, void *, void *) {
    MtkWlanNativeIf *self = OSDynamicCast(MtkWlanNativeIf, owner);
    const auto *request = static_cast<const mtk_join_params *>(params);
    int result = self && self->ops && self->core ? self->ops->v2.join(self->core, request) : -2;
    if (!result) self->recordAcceptedJoin(*request);
    *static_cast<int *>(rc) = result;
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::gatedDisconnect(OSObject *owner, void *, void *, void *, void *) {
    MtkWlanNativeIf *self = OSDynamicCast(MtkWlanNativeIf, owner);
    if (self && self->ops && self->core) self->ops->v2.disconnect(self->core);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::gatedStatus(OSObject *owner, void *out, void *, void *, void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf, owner);
    if (!self || !self->ops || !self->core) return kIOReturnNotReady;
    auto *status = static_cast<mtk_status *>(out);
    if (!status || self->ops->v2.get_status(self->core, status)) return kIOReturnNotReady;
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::gatedFindBss(OSObject *owner, void *peer, void *bssOut, void *noiseOut, void *phyOut) {
    MtkWlanNativeIf *self = OSDynamicCast(MtkWlanNativeIf, owner);
    if (!self || !self->ops || !self->core || !bssOut) return kIOReturnNotReady;
    auto *bss = static_cast<mtk_bss_info *>(bssOut);
    auto *noiseDbm = static_cast<int32_t *>(noiseOut);
    auto *phy = static_cast<uint64_t *>(phyOut);
    if (noiseDbm) *noiseDbm = 0;
    if (phy) *phy = 0;
    // Snapshot the active peer and its scan entry under the same driver gate.
    mtk_status status{};
    if (!peer && (self->ops->v2.get_status(self->core, &status) ||
                  status.state != MTK_ST_CONNECTED)) return kIOReturnNotReady;
    const auto *bssid = peer ? static_cast<const uint8_t *>(peer) : status.bssid;
    for (uint32_t n = 0; n < kBssSnap && self->ops->get_bss(self->core, n, bss) == 0; ++n) {
        if (memcmp(bss->bssid, bssid, 6) || (!peer && bss->channel != status.channel)) continue;
        if (noiseDbm && self->ctl && self->ctl->homeNoiseOps()) {
            int32_t measured = 0;
            if (self->ctl->homeNoiseOps()(self->core, bss->bssid, bss->channel, &measured) == 0 &&
                measured > -127 && measured < 0)
                *noiseDbm = measured;
        }
        if (phy && self->ctl && self->ctl->associationPhy())
            *phy = self->ctl->associationPhy()(self->core, bss->bssid);
        return kIOReturnSuccess;
    }
    return kIOReturnNotFound;
}

IOReturn MtkWlanNativeIf::gatedLqmBss(OSObject *owner, void *peer, void *bssOut, void *sampleOut, void *) {
    auto *self = OSDynamicCast(MtkWlanNativeIf, owner);
    auto *sample = static_cast<LqmObservation *>(sampleOut);
    if (!self || !sample || !peer) return kIOReturnBadArgument;
    IOService *provider = self->ctl ? self->ctl->coreService() : nullptr;
    if (provider) sample->hasTx = provider->callPlatformFunction(MTK_CORE_LINK_TX_COUNTS_V1, false, peer,
                                                               &sample->tx, nullptr, nullptr) == kIOReturnSuccess;
    return gatedFindBss(owner, peer, bssOut, &sample->noiseDbm, nullptr);
}

bool MtkWlanNativeIf::currentBss(mtk_bss_info &bss, int32_t *noiseDbm, uint64_t *phy) {
    return coreLoop && coreLoop->runAction(gatedFindBss, this, nullptr, &bss, noiseDbm, phy) == kIOReturnSuccess;
}

bool MtkWlanNativeIf::joinedSsidForBss(const uint8_t bssid[6], uint8_t ssid[32], uint8_t &ssidLen) {
    if (!bssid || !ssid || !lock) return false;
    bool found = false;
    IOLockLock(lock);
    if (nmLinkUp && !memcmp(bssid, nmBssid, sizeof(nmBssid)) &&
        mtkWclSsid::usable(nmSsid, nmSsidLen)) {
        memcpy(ssid, nmSsid, nmSsidLen);
        ssidLen = nmSsidLen;
        found = true;
    } else if (nmLinkUp && !memcmp(bssid, nmBssid, sizeof(nmBssid)) &&
               mtkWclSsid::usable(wantSsid, wantSsidLen)) {
        // A callback can announce the link before the status snapshot is read.
        memcpy(ssid, wantSsid, wantSsidLen);
        ssidLen = wantSsidLen;
        found = true;
    }
    IOLockUnlock(lock);
    return found;
}

IOReturn MtkWlanNativeIf::getWCL_LOW_LATENCY_INFO(apple80211_low_latency_info *d) {
    nativeCall(ctl, 'S', 525);
    if (!d) return kIOReturnError;
    store<uint32_t>(d, 0, 0);                   // no low-latency session: the join may go ahead
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::setWCL_ASSOCIATE(apple80211AssocCandidates *d) {
    nativeCall(ctl, 'S', 604);
    if (!d) return kIOReturnBadArgument;
    if (!bound || !ops || !core || !coreLoop) return kIOReturnNotReady;
    const uint8_t *b = (const uint8_t *)d;
    uint32_t ssidLen = load<uint32_t>(b, 0x1c), keyLen = load<uint32_t>(b, 0x44), cipher = load<uint32_t>(b, 0x48);
    const uint32_t auth = load<uint32_t>(b, 0x14);
    if (assocTraced++ < 8) nativeTrace(ctl, "assoc:request ssidLen=%u auth=0x%x cipher=%u keyLen=%u", ssidLen, auth, cipher, keyLen);
    if (ssidLen == 0 || ssidLen > 32) return kIOReturnBadArgument;
    mtk_join_params p;
    bzero(&p, sizeof(p));
    p.version = MTK_USER_API_VERSION;
    p.ssid_len = (uint8_t)ssidLen;
    memcpy(p.ssid, b + 0x20, ssidLen);
    // The candidate list (WCLJoinRequest::fillAssocCandidatesList / addAssocCandidates on 25G241): u32 count at +0x214,
    // entries of 18 bytes from +0x21c, the BSSID first (N-146 traced the associated AP's address there),
    // then the channel and a u16. The Family picks the BSS; a join that ignores it lands on the core's own favourite and
    // the Family re-joins forever (N-145: it wanted channels 52, 11, 108 in turn while the core sat on 52).
    uint32_t nCand = load<uint32_t>(b, 0x214);
    if (nCand >= 1) {
        memcpy(p.bssid, b + 0x21c, 6);
        if ((p.bssid[0] & 1) || !(p.bssid[0] | p.bssid[1] | p.bssid[2] | p.bssid[3] | p.bssid[4] | p.bssid[5])) bzero(p.bssid, 6);
    }
    if (assocTraced < 8) nativeTrace(ctl, "assoc:candidates %u bssid %02x:%02x:%02x:%02x:%02x:%02x rest %02x%02x%02x%02x%02x%02x %02x%02x%02x%02x%02x%02x",
                                     nCand, p.bssid[0], p.bssid[1], p.bssid[2], p.bssid[3], p.bssid[4], p.bssid[5],
                                     b[0x222], b[0x223], b[0x224], b[0x225], b[0x226], b[0x227], b[0x228], b[0x229], b[0x22a], b[0x22b], b[0x22c], b[0x22d]);
    int rc = -3;
    // A saved WPA3 password token is selected in the core, never read back.
    // The core requires this exact SSID and BSSID in its 6 GHz scan cache.
    // An older ABI rejects this key type (-1) before changing any state.
    const bool candidate = p.bssid[0] || p.bssid[1] || p.bssid[2] || p.bssid[3] || p.bssid[4] || p.bssid[5];
    const auto owe = mtkNativeOwe::classify(load<uint32_t>(b, 0x10), auth, load<uint32_t>(b, 0x18),
                                             keyLen, b + 0xd6, load<uint16_t>(b, 0xd4));
    if (owe == mtkNativeOwe::Request::invalid) return kIOReturnUnsupported;
    if (owe == mtkNativeOwe::Request::owe) {
        if (!candidate || !ctl->supportsOwe()) return kIOReturnUnsupported;
        // The core rechecks the selected SSID/BSSID, RSN AKM, PMF and RF band
        // under its command gate. A failed OWE selection ends this request.
        p.key_type = MTK_KEY_OWE;
        if (coreLoop->runAction(gatedJoin, this, &p, &rc) != kIOReturnSuccess) rc = -2;
        nativeTrace(ctl, "assoc:OWE result=%d", rc);
        return rc == 0 ? kIOReturnSuccess : kIOReturnNotReady;
    }
    const bool ordinarySae = auth == 0x1000;
    const bool wpa2Psk = auth == 8;
    // Other WPA3 suites, FT and combined/ambiguous selections cannot use the
    // ordinary SAE exchange. In particular they must not fall through as PSK.
    if (!ordinarySae && (auth & 0xf000)) return kIOReturnUnsupported;
    const bool explicitPassword = cipher == 10;
    if (wpa2Psk && explicitPassword) {
        // WCL can send a WPA2 passphrase after the card advertises SAE.
        // Derive outside the core gate, then use the existing PSK join.
        if (keyLen < 8 || keyLen > 63) return kIOReturnBadArgument;
        p.key_type = MTK_KEY_PMK;
        mtk_wpa_pmk(b + 0x50, keyLen, p.ssid, p.ssid_len, p.pmk);
        if (coreLoop->runAction(gatedJoin, this, &p, &rc) != kIOReturnSuccess) rc = -2;
    } else if (ordinarySae || explicitPassword) {
        if (!candidate || !ordinarySae) return kIOReturnUnsupported;
        p.key_type = MTK_KEY_SAE_SAVED;
        if (explicitPassword) {
            if (!keyLen || keyLen > 63) return kIOReturnBadArgument;
            rc = joinMenuPassword(p,b+0x50,keyLen);
        } else if (keyLen) return kIOReturnUnsupported;
        else if (coreLoop->runAction(gatedJoin,this,&p,&rc) != kIOReturnSuccess) rc = -2;
    } else if (candidate && !wpa2Psk) {
        p.key_type = MTK_KEY_SAE_SAVED;
        if (coreLoop->runAction(gatedJoin, this, &p, &rc) != kIOReturnSuccess) rc = -2;
    }
    if (!ordinarySae && !explicitPassword && (rc == -1 || rc == -3)) {
        if (wpa2Psk && (!keyLen || (cipher != 6 && cipher != 7))) return kIOReturnUnsupported;
        if (keyLen == 0) p.key_type = MTK_KEY_NONE;
        else if (cipher >= 6 && cipher <= 9 && keyLen == 32) {
            p.key_type = MTK_KEY_PMK;
            memcpy(p.pmk, b + 0x50, 32);
        } else return kIOReturnUnsupported;
        if (coreLoop->runAction(gatedJoin, this, &p, &rc) != kIOReturnSuccess) rc = -2;
    }
    mtk_zero(&p, sizeof(p));
    if (rc != 0) { nativeTrace(ctl, "assoc:core join=%d", rc); return rc == -1 ? kIOReturnBadArgument : kIOReturnNotReady; }
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::setWCL_LEAVE_NETWORK(apple80211_leave_network *) {
    nativeCall(ctl, 'S', 592);
    IOLockLock(lock);
    joinActive = false;
    leaves++;
    IOLockUnlock(lock);
    if (coreLoop && bound) coreLoop->runAction(gatedDisconnect, this);
    if (miscTraced++ < 12) nativeTrace(ctl, "assoc:leave");
    return kIOReturnSuccess;
}

IOReturn MtkWlanNativeIf::setWCL_JOIN_ABORT(apple80211_wcl_abort_join *) {
    nativeCall(ctl, 'S', 601);
    IOLockLock(lock);
    bool was = joinActive;
    joinActive = false;
    IOLockUnlock(lock);
    if (was && coreLoop && bound) coreLoop->runAction(gatedDisconnect, this);
    if (miscTraced++ < 12) nativeTrace(ctl, "assoc:abort (active=%u)", was);
    return kIOReturnSuccess;
}

// Link-path requests that configure features the core does not have: accepted and counted (a failure here makes
// WCLNetManager::setCurrentBSS abort the link-up and leave the network).
IOReturn MtkWlanNativeIf::setWCL_LINK_UP_DONE(void *) { nativeCall(ctl, 'S', 606); if (miscTraced++ < 12) nativeTrace(ctl, "wcl:link up done"); return kIOReturnSuccess; }
IOReturn MtkWlanNativeIf::setWCL_TRIGGER_CC(triggerCC *) { nativeCall(ctl, 'S', 602); return kIOReturnSuccess; }
IOReturn MtkWlanNativeIf::setWCL_SET_SCAN_HOME_AWAY_TIME(scanHomeAndAwayTime *) { nativeCall(ctl, 'S', 607); return kIOReturnSuccess; }
IOReturn MtkWlanNativeIf::setWCL_QOS_PARAMS(apple80211_wcl_qos_params *) { nativeCall(ctl, 'S', 605); return kIOReturnSuccess; }
IOReturn MtkWlanNativeIf::setWCL_ARP_MODE(apple80211_wcl_arp_mode *) { nativeCall(ctl, 'S', 600); return kIOReturnSuccess; }
IOReturn MtkWlanNativeIf::setWCL_SET_ROAM_LOCK(apple80211_set_roam_lock *) { nativeCall(ctl, 'S', 594); return kIOReturnSuccess; }
IOReturn MtkWlanNativeIf::setWCL_WNM_OPS(apple80211_wcl_wnm_config_t *d) { nativeCall(ctl, 'S', 628); return d ? kIOReturnSuccess : kIOReturnError; }
IOReturn MtkWlanNativeIf::setWCL_UPDATE_FAST_LANE(apple80211_fastlane *d) { nativeCall(ctl, 'S', 635); return d ? kIOReturnSuccess : kIOReturnBadArgument; }

// 0x1c6 apple80211_wcl_update_link_state: +0 bssid, +6 u8 up, +7/+8 flags, +0xc u32 down reason. The Family uses this
// update to bind its current-network state to the BSS the driver reported; skipping the superclass left the menu's
// current-network identity stale even though WCL_BSS_INFO already carried the SSID.
IOReturn MtkWlanNativeIf::setWCL_LINK_STATE_UPDATE(apple80211_wcl_update_link_state *d) {
    nativeCall(ctl, 'S', 468);
    if (!d) return kIOReturnBadArgument;
    const uint8_t *b = (const uint8_t *)d;
    if (linkStateTraced++ < 8) nativeTrace(ctl, "wcl:link state up=%u flags=%u/%u reason=%u radio=%u", b[6], b[7], b[8], load<uint32_t>(b, 0xc), linkUp());
    return IO80211InfraInterface::setWCL_LINK_STATE_UPDATE(d);
}

IOReturn MtkWlanNativeIf::getWCL_TRAFFIC_COUNTERS(apple80211_wcl_traffic_counters *d) {
    nativeCall(ctl, 'S', 527);
    if (!d) return kIOReturnError;
    bzero(d, 0x38);
    return kIOReturnSuccess;
}

// The current BSS as a beacon message (0x844 bytes at most: the 0x44 header and the IEs), 0xe00002bc while not associated.
IOReturn MtkWlanNativeIf::getWCL_BSS_INFO(apple80211_beacon_msg *d) {
    nativeCall(ctl, 'S', 526);
    if (!d) return kIOReturnBadArgument;
    mtk_bss_info bss;
    int32_t noiseDbm = 0;
    uint64_t phy;
    if (!currentBss(bss, &noiseDbm, &phy)) return kIOReturnError;
    uint8_t linkedSsid[32] = {};
    uint8_t linkedSsidLen = 0;
    const bool repaired = mtkWclSsid::hidden(bss.ssid, bss.ssid_len) &&
        joinedSsidForBss(bss.bssid, linkedSsid, linkedSsidLen) &&
        mtkWclSsid::verifiedBroadcastName(linkedSsid, linkedSsidLen, bss.ie, bss.ie_len, bss.probe_resp);
    // The scan publisher owns beaconMsg. Build this reply in the caller's buffer.
    buildBeacon(reinterpret_cast<uint8_t *>(d), bss, phy, noiseDbm,
                repaired ? linkedSsid : nullptr, repaired ? linkedSsidLen : 0);
    char ssidRecord[96];
    snprintf(ssidRecord, sizeof(ssidRecord), "cache %u linked %u proof %u repaired %u ch %u",
             bss.ssid_len, linkedSsidLen,
             mtkWclSsid::verifiedBroadcastName(linkedSsid, linkedSsidLen, bss.ie, bss.ie_len, bss.probe_resp) ? 1u : 0u,
             repaired ? 1u : 0u, bss.channel);
    setProperty("MtkNativeCurrentBssSsid", ssidRecord);
    if (bssInfoTraced++ < 4)
        nativeTrace(ctl, "wcl:bss info answered ch=%u ssidLen=%u repaired=%u ie=%u",
                    bss.channel, repaired ? linkedSsidLen : bss.ssid_len, repaired, bss.ie_len);
    return kIOReturnSuccess;
}

// 0x1cc, 0x214 bytes on 25G241 (AppleBCMWLANNetAdapter::getExtendedBssInfo): +0 apple80211_rate_set_data (u32 version kept, u16
// count at +4, entries at +8 of 12 bytes: u32 version, u32 Mb/s, u32 basic; up to 15), +0xbc HT MCS set (u32 version, 10 bytes
// of RX MCS bitmask), +0xcc VHT map (u32 version, u16 map, 0xffff none), +0xd4 HE map (same), +0xdc apple_mlo_context (0x37
// bytes, zero without MLO), +0x113 the associated WPA/RSN element as is (0x101 bytes). 24H32 had the element at +0xdd.
namespace {
// VHT MCS maps, 2 bits per stream (0 = MCS 0-7, 1 = 0-8, 2 = 0-9, 3 = none): what both sides support
inline uint16_t vhtMapAnd(uint16_t a, uint16_t b) {
    uint16_t r = 0;
    for (int s = 0; s < 8; s++) {
        uint16_t x = (a >> (2 * s)) & 3, y = (b >> (2 * s)) & 3;
        r |= (uint16_t)((x == 3 || y == 3 ? 3 : (x < y ? x : y)) << (2 * s));
    }
    return r;
}
// HE MCS maps use the same 2-bit slots but 0 means "not supported": clear the unused streams instead of
// copying the AP's 0xfffa upper bits, which Apple reads as VHT/unusable and labels the link 802.11ac.
inline uint16_t heMapAnd(uint16_t a, uint16_t b) {
    uint16_t r = 0;
    for (int s = 0; s < 8; s++) {
        uint16_t x = (a >> (2 * s)) & 3, y = (b >> (2 * s)) & 3;
        if (!x || !y) continue;
        r |= (uint16_t)((x < y ? x : y) << (2 * s));
    }
    return r;
}
} // namespace

IOReturn MtkWlanNativeIf::getWCL_EXTENDED_BSS_INFO(apple80211_extended_bss_info *d) {
    nativeCall(ctl, 'S', 533);
    if (!d) return kIOReturnError;
    uint8_t *b = (uint8_t *)d;
    static const uint32_t verOff[4] = {0, 0xbc, 0xcc, 0xd4};
    uint32_t ver[4];
    for (int i = 0; i < 4; i++) ver[i] = load<uint32_t>(b, verOff[i]);
    bzero(b, 0x214);
    for (int i = 0; i < 4; i++) store<uint32_t>(b, verOff[i], ver[i]);
    store<uint16_t>(b, 0xcc + 4, 0xffff);
    store<uint16_t>(b, 0xd4 + 4, 0xffff);
    mtk_bss_info bss;
    uint32_t nrates = 0, rsnLen = 0;
    bool hasVht = false, hasHe = false;
    if (currentBss(bss)) {
        const uint8_t *ie = bss.ie;
        const uint32_t n = bss.ie_len < MTK_BSS_IE_MAX ? bss.ie_len : MTK_BSS_IE_MAX;
        const uint8_t *wpa = nullptr;
        uint32_t wpaLen = 0;
        for (uint32_t p = 0; p + 2 <= n; p += 2 + ie[p + 1]) {
            const uint8_t id = ie[p], l = ie[p + 1];
            if (p + 2 + l > n) break;
            const uint8_t *v = ie + p + 2;
            if ((id == 1 || id == 50) && nrates < 15) {                              // Supported / Extended Supported Rates
                for (uint8_t k = 0; k < l && nrates < 15; k++, nrates++) {
                    store<uint32_t>(b, 8 + 12 * nrates + 4, (v[k] >> 1) & 0x3f);
                    store<uint32_t>(b, 8 + 12 * nrates + 8, (uint32_t)(v[k] >> 7));
                }
            } else if (id == 45 && l >= 13) {                                         // HT Capabilities: RX MCS set
                for (int k = 0; k < 10; k++) b[0xbc + 4 + k] = k < 2 ? v[3 + k] : 0;  // two streams here
            } else if (id == 191 && l >= 12 && bss.channel > 14) {                   // VHT Capabilities
                hasVht = true;
            } else if (id == 255 && l >= 22 && v[0] == 35) {                          // HE Capabilities (ext id 35)
                hasHe = true;
            } else if (id == 0x30 && !rsnLen && l + 2u <= 0x101) {                   // RSN
                memcpy(b + 0x113, ie + p, l + 2u);
                rsnLen = l + 2u;
            } else if (id == 0xdd && !wpa && l >= 4 && v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xf2 && v[3] == 0x01 && l + 2u <= 0x101) {
                wpa = ie + p;                                                        // WPA vendor element
                wpaLen = l + 2u;
            }
        }
        if (!rsnLen && wpa) { memcpy(b + 0x113, wpa, wpaLen); rsnLen = wpaLen; }
        store<uint16_t>(b, 4, (uint16_t)nrates);
    }
    // AppleSunriseWLAN's gl_io80211_get_extended_bss_info writes 0x0003 to the VHT/HE map
    // fields (not the raw AP MCS map) when the BSS has that capability; mimic it so the
    // Family reports the current link as HE/802.11ax.
    if (hasVht) store<uint16_t>(b, 0xcc + 4, 0x0003);
    if (hasHe) store<uint16_t>(b, 0xd4 + 4, 0x0003);
    if (extBssTraced++ < 4) nativeTrace(ctl, "wcl:extended bss info rates=%u rsn=%u", nrates, rsnLen);
    return kIOReturnSuccess;
}

void MtkWlanNativeIf::postLinkStatus(const uint8_t bssid[6], bool up, uint32_t reason) {
    uint8_t p[0x10];
    bzero(p, sizeof(p));
    memcpy(p, bssid, 6);
    p[6] = up ? 1 : 0;
    if (!up) store<uint32_t>(p, 8, reason);
    postEvent(kEventLinkStatus, p, sizeof(p));
    if (linkStatusTraced++ < 8) nativeTrace(ctl, "wcl:link status posted up=%u reason=%u", up, reason);
}

// The sequence the Family's WCL layer expects after a join: 0xd8 up (only this leaves LINK_DOWN; its link-up asks 0x1b1 for the
// current BSS, which is what GET SSID / BSSID / CHANNEL then answer from), then the join manager's four events.
void MtkWlanNativeIf::finishJoin(bool ok, const uint8_t bssid[6]) {
    if (ok) {
        uint8_t linkedSsid[32] = {};
        uint8_t linkedSsidLen = 0;
        // Core-managed recovery can connect without another WCL request. Use
        // the authorized station state rather than the last requested SSID.
        mtk_status authoritative{};
        if (coreLoop &&
            coreLoop->runAction(gatedStatus, this, &authoritative, nullptr, nullptr) == kIOReturnSuccess &&
            authoritative.state == MTK_ST_CONNECTED && authoritative.port_open &&
            !memcmp(authoritative.bssid, bssid, 6) &&
            mtkWclSsid::usable(reinterpret_cast<const uint8_t *>(authoritative.ssid),
                               authoritative.ssid_len)) {
            linkedSsidLen = authoritative.ssid_len;
            memcpy(linkedSsid, authoritative.ssid, linkedSsidLen);
        }
        const uint64_t phy = ctl && ctl->associationPhy() ? ctl->associationPhy()(core, bssid) : 0;
        if (phy && phy != publishedPhy) {
            // Only the driver's workqueue enters here. WCL keeps its EHT flag when it
            // reparses a beacon. Drop the old scan object *before* link-up's BSS query
            // if the negotiated link must present a lower PHY than the AP advertised.
            mtk_bss_info current;
            const bool wasHigher = (publishedPhy & 0xffffffffffffULL) == (phy & 0xffffffffffffULL) &&
                uint8_t(publishedPhy >> 48) == MTK_PHY_EHT + 1 && uint8_t(phy >> 48) != MTK_PHY_EHT + 1;
            if (uint8_t(phy >> 48) != MTK_PHY_EHT + 1 && (wasHigher ||
                (currentBss(current) && !memcmp(current.bssid, bssid, 6) &&
                 current.ie_len <= sizeof(current.ie) &&
                 mtkWclPhy::copy(nullptr, current.ie, current.ie_len, phy) < current.ie_len))) {
                // sendIOUCToWcl requires its workqueue gate held by a non-workloop
                // thread. A timer callback can meet this contract without holding
                // the core gate. Never enter WCL from an incompatible context.
                IOReturn rc = kIOReturnNotReady;
                if (bound && queued && queued == (IOWorkLoop *)getWorkQueue() &&
                    queued->inGate() && !queued->onThread() && coreLoop && !coreLoop->inGate())
                    rc = routeIoctlToWcl(0x802869c8u, 90, nullptr, 0);
                setProperty("MtkWclPhyCacheClearRc", uint32_t(rc), 32);
            }
            publishedPhy = phy;
        }
        IOLockLock(lock);
        memcpy(nmBssid, bssid, 6);
        if (!linkedSsidLen && mtkWclSsid::usable(wantSsid, wantSsidLen) &&
            (!memcmp(wantBssid, bssid, 6) || !memcmp(wantBssid, "\0\0\0\0\0\0", 6))) {
            linkedSsidLen = wantSsidLen;
            memcpy(linkedSsid, wantSsid, linkedSsidLen);
        }
        nmSsidLen = linkedSsidLen;
        memcpy(nmSsid, linkedSsid, sizeof(nmSsid));
        nmLinkUp = true;
        linkDownPending = false;
        IOLockUnlock(lock);
        uint8_t currentAp[6];
        memcpy(currentAp, bssid, sizeof(currentAp));
        setCurrentApAddress(reinterpret_cast<ether_addr *>(currentAp));
        postLinkStatus(bssid, true, 0);
    }
    uint32_t assoc[2] = {ok ? 0u : 1u, 0};
    postEvent(kEventAssoc, assoc, sizeof(assoc));
    uint8_t join[0x1c];
    bzero(join, sizeof(join));
    store<uint16_t>(join, 0, ok ? 0 : 1);
    memcpy(join + 5, bssid, 6);
    store<uint32_t>(join, 0x14, assoc[0]);
    postEvent(kEventJoin, join, sizeof(join));
    if (ok) {
        uint8_t first[0x14];                    // u16 status, u16 ieee status, +4 bssid, +0xc u64 (left zero)
        bzero(first, sizeof(first));
        memcpy(first + 4, bssid, 6);
        postEvent(kEventFirstBeacon, first, sizeof(first));
        uint8_t done[0xa4];
        bzero(done, sizeof(done));
        memcpy(done + 4, bssid, 6);
        postEvent(kEventConnect, done, sizeof(done));
        joinsOk++;
    } else joinsFailed++;
    char s[112];
    snprintf(s, sizeof(s), "requests %u ok %u failed %u leaves %u linkdowns %u linkup %u beaconreports %u", joinsRequested, joinsOk, joinsFailed, leaves, linkDowns, nmLinkUp, beaconReports);
    setProperty("MtkNativeJoin", s);
    if (assocTraced++ < 16) nativeTrace(ctl, "assoc:result ok=%u", ok);
}

// The interface's link quality (ifnet LQM: -1 unknown, 20 minimally viable, 50 poor, 100 good). Without it
// State:/Network/Interface/<if>/LinkQuality stays unset and apsd treats the link as bad (isBadLQ), so push and with
// it iMessage, FaceTime and Handoff never connect over Wi-Fi.
void MtkWlanNativeIf::reportLinkQuality(int32_t lq) {
    if (lq == lqReported) return;
    lqReported = lq;
    IOReturn r = setLQM((uint64_t)(int64_t)lq);
    if (miscTraced++ < 12) nativeTrace(ctl, "lqm:%d rc=0x%x", lq, r);
}

// Every 10 ms on the work queue. A link the core dropped is reported down; an outstanding join is watched through the core's
// join_result callback and its status (a join the core answered "already there" fires no callback); a link the core restored
// by itself (its manager rejoins the wanted network after a loss) is announced again with the full sequence.
void MtkWlanNativeIf::serviceJoin() {
    if (!bound || !ops || !core) return;
    IOLockLock(lock);
    bool active = joinActive, down = false;
    uint8_t downBssid[6];
    if (linkDownPending) {
        linkDownPending = false;
        if (nmLinkUp) { nmLinkUp = false; down = true; memcpy(downBssid, nmBssid, 6); linkDowns++; }
    }
    IOLockUnlock(lock);
    if (down) {
        setCurrentApAddress(nullptr);
        postLinkStatus(downBssid, false, 1);
        reportLinkQuality(-1);
    }
    if (!active) {
        if ((++reannouncePolls % 50) != 0) return;                                 // every 500 ms
        // The Family's net manager wants to hear that beacons keep arriving: WCLNetManager::updateBeaconCounter (event 0xaf,
        // u32 count at +0x54) sets a flag its missed-beacons check clears; without the event it raises the fault
        // "missed beacons timeout" about 60 s after every join and leaves the network (N-147). The core refreshes the BSS
        // cache entry on every beacon or probe response it hears, so the entry's age says whether the AP is still heard.
        IOLockLock(lock);
        bool up = nmLinkUp && radioUp;                                                 // the core still has the association
        uint8_t curBssid[6];
        memcpy(curBssid, nmBssid, 6);
        IOLockUnlock(lock);
        mtk_bss_info bss;
        if (up && (reannouncePolls % 100) == 0 && coreLoop) {                         // once a second
            // N-148: gating this on the cache entry's age starved on a channel the core only refreshes during scans (the
            // firmware keeps beacons of the associated AP to itself), and the Family raised BeaconLoss again. The core's
            // own link state is the truth here: it drops the link when the AP goes away, and that reaches the Family as 0xd8.
            LqmObservation sample{};
            const bool found = coreLoop->runAction(gatedLqmBss, this, curBssid, &bss, &sample) == kIOReturnSuccess;
            const int32_t noiseDbm = sample.noiseDbm;
            uint8_t m[0x58];
            bzero(m, sizeof(m));
            uint32_t interval = (found && bss.beacon_interval) ? bss.beacon_interval : 100;
            uint32_t perSecond = (1000u * 1000u / 1024u) / interval + 1;               // beacons in the last second, at least 1
            store<uint32_t>(m, 0x54, perSecond);
            postEvent(kEventBeaconCounter, m, sizeof(m));
            if (lqmMsg) {
                bzero(lqmMsg, kLqmSize);
                lqmMsg[0] = 1;
                store<int32_t>(lqmMsg, 4, found ? bss.rssi : -60);
                if (found && noiseDbm < 0) {
                    lqmMsg[0x0e] = 1;
                    store<int16_t>(lqmMsg, 0x10, static_cast<int16_t>(noiseDbm));
                }
                if (sample.hasTx) {
                    store<uint32_t>(lqmMsg, 0x14, sample.tx.failures);
                    store<uint32_t>(lqmMsg, 0x1c, sample.tx.frames);
                }
                store<uint32_t>(lqmMsg, 0x24, rxDelivered);
                store<uint32_t>(lqmMsg, 0x28, perSecond);                               // beacons heard
                lqmMsg[0x30] = 1;
                lqmMsg[0x54] = 1;
                lqmMsg[0x1d8] = 1;
                lqmMsg[0x1d9] = 1;
                lqmTick++;
                const IOReturn posted = postEvent(kEventLqmUpdate, lqmMsg, kLqmSize);
                char record[144];
                snprintf(record, sizeof(record), "event %u channel %u valid %u dbm %d rc 0x%x txKnown %u txFrames %u txFail %u",
                         lqmTick, found ? bss.channel : 0u, (found && noiseDbm < 0) ? 1u : 0u,
                         found ? noiseDbm : 0, static_cast<unsigned>(posted), sample.hasTx ? 1u : 0u,
                         sample.tx.frames, sample.tx.failures);
                setProperty("MtkNativeLqmNoise", record);
            }
            int32_t rssi = found ? bss.rssi : -60;
            if (found && ctl)
                for (const uint8_t *e = bss.ie, *end = bss.ie + (bss.ie_len > MTK_BSS_IE_MAX ? MTK_BSS_IE_MAX : bss.ie_len);
                     e + 2 <= end && e + 2 + e[1] <= end; e += 2 + e[1])
                    if (e[0] == 7 && e[1] >= 3) { ctl->noteApCountry(e + 2); break; }   // Country element
            reportLinkQuality(rssi >= -75 ? 100 : rssi >= -85 ? 50 : 20);
            beaconReports++;
        }
        IOLockLock(lock);
        // The core connection manager may recover a failed first join, or
        // auto-connect during boot, without another setWCL_ASSOCIATE. The
        // Family still needs the complete link-up sequence for that real link.
        bool want = radioUp && !nmLinkUp && !linkDownPending;
        IOLockUnlock(lock);
        if (want && currentBss(bss)) {
            if (miscTraced++ < 12) nativeTrace(ctl, "wcl:link restored by core, announcing again ch=%u", bss.channel);
            finishJoin(true, bss.bssid);
        }
        return;
    }
    IOLockLock(lock);
    if (!joinActive) { IOLockUnlock(lock); return; }
    const uint32_t serial = joinsRequested;
    const bool timeout = ++joinPolls >= kJoinTimeoutPolls;
    const bool poll = !joinDone && (joinPolls % 10) == 0;
    IOLockUnlock(lock);
    mtk_status status;
    bool polled = poll && coreLoop && coreLoop->runAction(gatedStatus, this, &status) == kIOReturnSuccess;
    IOLockLock(lock);
    if (!joinActive || serial != joinsRequested) { IOLockUnlock(lock); return; }
    int result = joinResult;
    bool failed = joinDone && result != MTK_JOIN_OK;
    bool up = joinDone ? result == MTK_JOIN_OK :
        polled && status.state == MTK_ST_CONNECTED && status.port_open &&
        status.ssid_len == wantSsidLen && !memcmp(status.ssid, wantSsid, wantSsidLen) && wantedPeer(status.bssid);
    if (!up && !failed && !timeout) { IOLockUnlock(lock); return; }
    uint8_t bssid[6];
    memcpy(bssid, up && !joinDone ? status.bssid : joinBssid, 6);
    joinActive = false;
    joinDone = false;
    IOLockUnlock(lock);
    if (up) finishJoin(true, bssid);
    else {
        if (timeout && !failed && coreLoop) coreLoop->runAction(gatedDisconnect, this);
        nativeTrace(ctl, "assoc:failed result=%d timeout=%u", result, timeout);
        finishJoin(false, bssid);
    }
}

// 0x22d DBRG_ENTROPY (slot 662, new on 25G241): the Family hands the driver entropy for its random generator; ours has no DRBG,
// the bytes are accepted and dropped (a refusal is counted against the join path).
IOReturn MtkWlanNativeIf::setDBRG_ENTROPY(apple80211_drbg_entropy *d) { nativeCall(ctl, 'S', 662); return d ? kIOReturnSuccess : kIOReturnBadArgument; }

// 0x23a HE_CAPABILITY (slot 543). The Family asks HE twice: card-specific through handleCardSpecific (that one carries the
// HE fields we declare) and as this protocol slot, which only has to exist and succeed. It returned kIOReturnSuccess before
// only because iface_stubs.inc had been edited by hand, and every regeneration reverted it to kIOReturnUnsupported
// (IO80211-REV-NOTES §二). Owning it here keeps the success across regeneration, with the same bytes on the wire as before.
IOReturn MtkWlanNativeIf::getHE_CAPABILITY(apple80211_he_capability *d) {
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 11, 0x260b0000u);
    store<uint64_t>(d, 26, 0xfffafffafffafffaULL);
    return kIOReturnSuccess;
}

// 0x5e VIRTUAL_IF_CREATE (slot 558). This is where the Family actually asks for awdl0: the payload carries the address and
// the role it wants, and the driver reports back the BSD name. The generated stub answered kIOReturnUnsupported, so the
// Family never reached the controller's createVirtualInterface factory and no AWDL object was ever handed over -- measured
// as I:5e=4 requests with zero vif: traces. The work sits on the controller, where attachVirtualInterface and the object are.
IOReturn MtkWlanNativeIf::setVIRTUAL_IF_CREATE(apple80211_virt_if_create_data *a1) {
    nativeCall(ctl, 'S', 558);
    return ctl ? ctl->familyVirtualIfCreate(a1) : kIOReturnNotReady;
}

// ---- everything else: generated stubs (unsupported, counted per slot) ---------------------------------------------------------
#define MTK_IFACE_DEFS
#include "iface_stubs.inc"
#undef MTK_IFACE_DEFS
