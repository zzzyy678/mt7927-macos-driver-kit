// <wtl> project: mtkwlannative | file: src/MtkWlanNative.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// See MtkWlanNative.hpp. The start sequence, the CoreCapture option values and the request allow-list are adapted from
// ga403wm-hackintosh kexts/itlmt7925Native/itlmt7925_wifi.cpp (BSD-3-Clause-Clear, Copyright (c) 2026 thanhnndev and
// contributors); every offset was re-read in the 25G241 dump (the kcabi dump of 25G241) before use.
#include "MtkWlanNative.hpp"
#include "MtkNativeChannels.hpp"
#include "MtkAwdl.hpp"
#include <kern/thread_call.h>
#include <sys/random.h>
#include <kern/clock.h>
#include <libkern/libkern.h>
#define MTK_NATIVE_VERSION "0.4.16d45"
#include "MtkWlanNativeIf.hpp"
#include "MtkWlanNativeProvider.hpp"

#include "MtkNativeTrace.hpp"
#include <IOKit/IOLib.h>
#include <IOKit/network/IONetworkMedium.h>
#include <pexpert/pexpert.h>
#include <string.h>

#define super IO80211Controller
OSDefineMetaClassAndStructors(MtkWlanNative, IO80211Controller)

namespace {
const char kOwnerId[] = "org.watchthelight.MtkWlanNative";
const int kProhibited = 0x3a;              // ENOTSUP, what Apple's driver answers for a refused request

template <typename T>
inline void put(uint8_t *block, size_t off, T v) { memcpy(block + off, &v, sizeof(v)); }
inline void rel(void *o) { if (o) ((OSObject *)o)->release(); }

// Requests the controller or the interface answer with a handler whose layout was read from Apple's driver. Everything else is
// refused with ENOTSUP, which userland treats as "not supported" and carries on (the reference's call recorder proved it).
bool commandAllowed(int cmd) {
    switch (cmd) {
    case 0x2b: case 0x2c:                                   // DRIVER_VERSION, HARDWARE_VERSION (updateStaticProperties)
    case 0x0c: case 0x13: case 0x33:                        // CARD_CAPABILITIES, POWER, COUNTRY_CODE
    case 0x04: case 0x05: case 0x08: case 0x0f: case 0x10:  // CHANNEL, POWERSAVE, (0x8), OP_MODE, RSSI
    case 0x16b: case 0x1d5: case 0x200:                     // USB_HOST_NOTIFICATION, OS_FEATURE_FLAGS, INFRA_ENUMERATED
    case 0x1b: case 0xfe:                                   // SUPPORTED_CHANNELS, HW_SUPPORTED_CHANNELS
    case 0x1b9: case 0x1b3:                                 // WCL_SCAN_REQ, WCL_SCAN_ABORT: the Family asks before calling slots 603/598 (N-139: refused 32 times)
    case 0x1ab: case 0x1ba: case 0x1b6: case 0x1a9: case 0x1b7:   // stage D: LOW_LATENCY_INFO, ASSOCIATE, JOIN_ABORT, LEAVE_NETWORK, TRIGGER_CC
    case 0x1b1: case 0x1cc: case 0x1b2: case 0x1bc: case 0x1c6:   // BSS_INFO, EXTENDED_BSS_INFO, TRAFFIC_COUNTERS, LINK_UP_DONE, LINK_STATE_UPDATE
    case 0x1be: case 0x1f6: case 0x1bb: case 0x1b5: case 0x1ac: case 0x1eb:   // accepted and recorded on the link path
    case 0x170: case 0x22d:                                 // SET_MAC_ADDRESS (the private address, asked before every join; N-141 died here), DBRG_ENTROPY
    case 0x37: case 0x39: case 0xc3:                        // GUARD_INTERVAL, MCS, MCS_VHT (native #1: what Wi-Fi details show)
    case 0x23a:                                             // HE_CAPABILITY (Wi-Fi 6: card capabilities + getHE_CAPABILITY)
    // 2026-11-07 AWDL probe-gate experiment t2: unblock the probe (0xcc8 slot) for
    // the 16 commonly-asked commands (fully mapped by REA/Ghidra against IO80211Family):
    case 0x15a:                                             // getBEACON_INFO
    case 0x0cf:                                             // getCHANNELS_INFO
    case 0x0ff:                                             // getBTCOEX_PROFILE
    case 0x01c:                                             // getLOCALE
    case 0x055:                                             // setIE
    case 0x1a8:                                             // getWCL_FW_HOT_CHANNELS
    case 0x174:                                             // getBSS_BLACKLIST
    case 0x187:                                             // getSLOW_WIFI_FEATURE_ENABLED
    case 0x176:                                             // getTXRX_CHAIN_INFO
    case 0x0d8:                                             // setROAM_PROFILE
    case 0x233:                                             // getCONNECTION_ID
    case 0x0c0:                                             // setOFFLOAD_NDP
    case 0x161:                                             // getNSS
    case 0x100:                                             // unidentified single ask (getSTA_STATS-like candidate)
    case 0x103:                                             // getMAX_NSS_FOR_AP (btcoex max nss for ap)
    case 0x1ae:                                             // setWCL_ROAM_PROFILE_CONFIG
    case 0x0bf:                                             // setOFFLOAD_ARP
    case 0x216:                                             // getPLATFORM_CONFIG
    // AWDL bring-up step 1 (2026-11-08): APPLE80211_IOC_VIRTUAL_IF_CREATE = 94 (0x5e).
    // The Family validates a 32-byte apple80211_virt_if_create_data
    // (version@0, mac@4, unk1@10, role@12, bsd_name@16) and forwards it to the
    // driver. Role 6 is AWDL. Reference: REV/reference/mt7922-awdl/.
    // Allowing it lets the Family reach our createVirtualInterface() override so
    // the first question can be answered: does it ever ask for role 6?
    case 0x5e:
        return true;
    // AWDL bring-up step 2 (2026-11-13; d7). With 0x5e allowed the Family now creates the role-6
    // vif through our factory, the object starts, registers, and its BSD interface comes up with a
    // fe80:: address -- but not one of the 63 IO80211AWDLProtocol slots has ever been called, and
    // the live command census shows it asking for exactly four AWDL selectors that this allow-list
    // then refuses: 0x7d (125 AWDL_BSSID), 0x7e (126 AWDL_ELECTION_METRIC), 0x97 (151
    // AWDL_SYNC_FRAME_TEMPLATE) and 0xa4 (164 AWDL_PEER_TRAFFIC_REGISTRATION). Answering
    // "prohibited" stops a command at the controller, so it can never reach the vif that is supposed
    // to serve it. Numbers are APPLE80211_IOC_AWDL_* from the Tahoe apple80211_ioctl.h; several land
    // on a generated unsupported stub, which is the same answer as before, so allowing them can only
    // add calls, never change a reply.
    case 0x74: case 0x75: case 0x76: case 0x77: case 0x78: case 0x79:   // 116 SYNC_PARAMS .. 121 ELECTION_ALGORITHM_ENABLED
    case 0x7a: case 0x7b: case 0x7c: case 0x7d: case 0x7e: case 0x7f:   // 122 ELECTION_ID .. 127 WINDOW_AP_ALIGNMENT
    case 0x80: case 0x81: case 0x83: case 0x84: case 0x85: case 0x86:   // 128 BEACON_ALIGNMENT, 129 CHANNEL_SEQUENCE, 131 OUI .. 134 SYNC_STATE
    case 0x87: case 0x88: case 0x89: case 0x8a: case 0x8b: case 0x8c:   // 135 ELECTION_RSSI_THRESHOLDS .. 140 NON_ELECTION_SYNC_PERIOD
    case 0x8d: case 0x8e: case 0x90: case 0x91: case 0x92: case 0x93:   // 141 EXT_OPT_OUT, 142 MASTER_DATABASE, 144 BATTERY .. 147 BT_COEX_ENABLED
    case 0x94: case 0x95: case 0x96: case 0x97: case 0x9b: case 0x9e:   // 148 STRATEGY .. 151 SYNC_FRAME_TEMPLATE, 155 ELECTION_PARAMS, 158 DEVICE_CAPABILITIES
    case 0x9f: case 0xa0: case 0xa1: case 0xa2: case 0xa4:              // 159 RSSI_MEASURE_REQUEST .. 162 CTL, 164 PEER_TRAFFIC_REGISTRATION
    case 0xf4: case 0xf6: case 0xf7: case 0xf9: case 0xfa: case 0xfd:   // 244 PREFERRED_CHANNELS, 246 RSDB_CAPS, 247 DEV_STATS, 249 COMMON_CHANNEL, 250 PEERS_INFO, 253 NEARBY_LOG
    case 0x106: case 0x107: case 0x152: case 0x154: case 0x155: case 0x15f:  // 262 DFSP_CONFIG, 263 DFSP_UCSA_CONFIG, 338 CCA, 340 SIDECAR_STATISTICS, 341 CAPABILITIES, 351 SIDECAR_DIAGNOSTICS
        return true;
    default:
        return false;
    }
}

// AWDL-observability (phase 1): the Family keeps asking the AWDL skywalk ioctls
// (the 0x13?/0x01? family recorded in MtkNativeRejectedCodes) that we do not
// answer yet. Recognise the codes seen so their requests are easy to grep.
bool awdlFamilyCmd(unsigned long cmd) {
    unsigned v = (unsigned)(cmd & 0xffff);
    return v == 0x161 || v == 0x0cf || v == 0x15a || v == 0x0ff || v == 0x01c ||
           v == 0x233 || v == 0x0c0 || v == 0x1ae || v == 0x0d8 || v == 0x216 ||
           v == 0x055 || v == 0x1a8 || v == 0x174 || v == 0x187 || v == 0x0bf ||
           v == 0x176;
}
} // namespace

// ---- probe: enabled and the ABI guard ----------------------------------------------------------------------------------

bool MtkWlanNative::attach(IOService *provider) {
    auto *bridge = OSDynamicCast(MtkWlanNativeProvider, provider);
    if (!bridge || !bridge->wifiQueue()) return false;
    if (wq && wq != bridge->wifiQueue()) return false;
    // Matching attaches before probe and reattaches before start. Both base
    // calls may consult the work loop, so retain it before the first attach.
    const bool firstAttach = !wq;
    if (firstAttach) {
        wq = bridge->wifiQueue();
        wq->retain();
    }
    if (super::attach(provider)) return true;
    if (firstAttach) {
        wq->release();
        wq = nullptr;
    }
    MtkWlanNativeProvider::decline(bridge->getProvider(), "Wi-Fi controller attach failed");
    return false;
}

IOService *MtkWlanNative::probe(IOService *provider, SInt32 *score) {
    auto *bridge = OSDynamicCast(MtkWlanNativeProvider, provider);
    if (!bridge || !wq || wq != bridge->wifiQueue()) return nullptr;
    IOService *matched = super::probe(provider, score);
    IOService *backend = bridge->getProvider();
    if (!matched || !backend) {
        MtkWlanNativeProvider::decline(backend, "Wi-Fi controller probe failed");
        return nullptr;
    }
    // Claim only for an actual controller match. A bridge without a client
    // retains the core's ordinary unclaimed Ethernet fallback deadline.
    backend->callPlatformFunction(MTK_CORE_FE_CLAIM, false, nullptr, nullptr, nullptr, nullptr);
    return this;
}

// ---- CoreCapture objects IO80211Controller::start needs -----------------------------------------------------------------

// CCPipeOptions / CCStreamOptions as Apple fills them for its control-path logger (IO80211Controller::setupControlPathLogging):
// pipe +0 type (0 = CCLogPipe), +0x10 size, +0x18 min log size to notify, +0x20 notify threshold, +0x24 file name, +0x124 log
// identifier, +0x224 file size, +0x228 number of files, +0x244 directory; stream +0 type (0 = CCLogStream), +8 / +0xc level
// (-1 = Apple's default), +0x58 name.
// CCPipe / CCStream objects are IOServices (single inheritance, IOService first), so the opaque pointer is the IOService.
static bool startCC(void *obj, IOService *owner) { return obj ? ((IOService *)obj)->start(owner) : false; }

void MtkWlanNative::startCapturePipes(IOService *owner) {
    nativeTrace(this, "cc:log pipe start=%u", startCC(logPipe, owner));
    nativeTrace(this, "cc:fault pipe start=%u", startCC(dataPipe, owner));
    nativeTrace(this, "cc:fault stream start=%u", startCC(dataStream, owner));
}

bool MtkWlanNative::makeLogger(IOService *owner) {
    uint8_t *po = (uint8_t *)IOMallocZero(kCCPipeOptionsSize);
    uint8_t *so = (uint8_t *)IOMallocZero(kCCStreamOptionsSize);
    bool ok = false;
    if (po && so) {
        put<uint32_t>(po, 0x000, 0);
        put<uint64_t>(po, 0x010, 0x10000);
        put<uint64_t>(po, 0x018, 0x6666);
        put<uint32_t>(po, 0x020, 0x3e8);
        strlcpy((char *)po + 0x024, "MtkWlanNative", 0x100);
        strlcpy((char *)po + 0x124, "MtkWlanNative", 0x100);
        put<uint32_t>(po, 0x224, 0x200000);
        put<uint32_t>(po, 0x228, 2);
        strlcpy((char *)po + 0x244, "WiFi", 0x100);
        put<uint32_t>(so, 0x000, 0);
        put<uint32_t>(so, 0x008, 0xffffffffu);
        put<uint32_t>(so, 0x00c, 0xffffffffu);
        strlcpy((char *)so + 0x058, "MtkWlanNative", 0xf0);
        logPipe = CCPipe::withOwnerNameCapacity(owner, kOwnerId, "MtkWlanNative", (const CCPipeOptions *)po);
        // CCLogStream::initWithPipeAndName casts the pipe to CCLogPipe without a null check: never pass a null pipe
        if (logPipe) logStream = CCStream::withPipeAndName(logPipe, "MtkWlanNative", (const CCStreamOptions *)so);
        ok = logPipe && logStream;
    }
    if (po) IOFree(po, kCCPipeOptionsSize);
    if (so) IOFree(so, kCCStreamOptionsSize);
    return ok;
}

// Fault reporter: IO80211FaultReporter(CCFaultReporter(CCDataStream(CCDataPipe))), with the option values Apple's PCIe bus layer
// uses for its crash-tracer log: pipe type 1, +4 = 2 (log type), +8 = 6 (data type), +0x10 = 0x40 (size), +0x230 = the owner;
// stream type 1, +8 = -1 as a qword.
bool MtkWlanNative::makeFaultReporter(IOService *owner) {
    uint8_t *po = (uint8_t *)IOMallocZero(kCCPipeOptionsSize);
    uint8_t *so = (uint8_t *)IOMallocZero(kCCStreamOptionsSize);
    bool ok = false;
    if (po && so && wq) {
        put<uint32_t>(po, 0x000, 1);
        put<uint32_t>(po, 0x004, 2);
        put<uint64_t>(po, 0x008, 6);
        put<uint64_t>(po, 0x010, 0x40);
        strlcpy((char *)po + 0x024, "MtkWlanNativeFault", 0x100);
        strlcpy((char *)po + 0x124, "MtkWlanNativeFault", 0x100);
        strlcpy((char *)po + 0x244, "WiFi", 0x100);
        put<uint64_t>(po, 0x230, (uint64_t)(uintptr_t)owner);
        put<uint32_t>(so, 0x000, 1);
        put<uint64_t>(so, 0x008, ~0ull);
        dataPipe = CCPipe::withOwnerNameCapacity(owner, kOwnerId, "MtkWlanNativeFault", (const CCPipeOptions *)po);
        // The factories only alloc and init. CCDataPipe::start (an IOService start nobody else calls for a pipe that is not
        // matched by the catalogue) creates the pipe's notify timer; without it the first completed fault report panics in
        // CCDataPipe::enqueueBlob (N-143, null timer at pipe->priv+0x38). Start the pipe and the stream the way IOKit would.
        if (dataPipe) dataStream = CCStream::withPipeAndName(dataPipe, "MtkWlanNativeFault", (const CCStreamOptions *)so);
        if (dataStream) ccFault = CCFaultReporter::withStreamWorkloop((CCDataStream *)dataStream, (IOWorkLoop *)wq);
        if (ccFault) fault = IO80211FaultReporter::allocWithParams(ccFault);
        ok = fault != nullptr;
    }
    if (po) IOFree(po, kCCPipeOptionsSize);
    if (so) IOFree(so, kCCStreamOptionsSize);
    return ok;
}

// ---- start / stop --------------------------------------------------------------------------------------------------------

bool MtkWlanNative::start(IOService *bridgeService) {
    auto *bridge = OSDynamicCast(MtkWlanNativeProvider, bridgeService);
    if (!bridge || !wq || wq != bridge->wifiQueue()) return false;
    coreProvider = bridge->getProvider();
    if (!coreProvider) return false;
    coreProvider->retain();
    hardwareModel = coreProvider->getProperty("MtkIsMt7927") == kOSBooleanTrue
        ? "MediaTek MT7927" : "MediaTek MT7925";
    nativeTrace(this, "ctl:start");
    // v5 (0.12.1) adds the rate details and the country code, v4 (0.11.0) set_mac; a v3 core (0.10.0) still works
    // v6 adds the AWDL radio window (awdl_roc / awdl_roc_state / awdl_roc_abort) and is a strict superset of v5
    const mtk_core_ops_v7 *v7 = nullptr;
    if (coreProvider->callPlatformFunction(MTK_CORE_OPS_V7, false, (void *)&v7, &core, nullptr, nullptr) == kIOReturnSuccess &&
        v7 && core && v7->v6.v5.v4.v3.v2.v1.version == MTK_CORE_API_V7 &&
        v7->v6.v5.v4.v3.v2.v1.size >= sizeof(*v7) && v7->get_rf3_channels) {
        coreProvider->callPlatformFunction(MTK_CORE_SUBSET_SCAN_V2, false, &subsetScan, nullptr, nullptr, nullptr);
        coreProvider->callPlatformFunction(MTK_CORE_RNR_SOURCE_V1, false, &rnrSource, nullptr, nullptr, nullptr);
        coreProvider->callPlatformFunction(MTK_CORE_PASSIVE_SCAN_V1, false, &passiveScan, nullptr, nullptr, nullptr);
        coreProvider->callPlatformFunction(MTK_CORE_RESTRICTED_SCAN_V1, false, &restrictedScan, nullptr, nullptr, nullptr);
        coreProvider->callPlatformFunction(MTK_CORE_PARTIAL_SCAN_V1, false, &partialScan, nullptr, nullptr, nullptr);
        if (partialScan) {
            coreProvider->callPlatformFunction(MTK_CORE_QUEUED_ACTIVE_SCAN_V1, false, &queuedActiveScan, nullptr, nullptr, nullptr);
            coreProvider->callPlatformFunction(MTK_CORE_SIX_HOME_SCAN_V1, false, &sixHomeScan, nullptr, nullptr, nullptr);
            coreProvider->callPlatformFunction(MTK_CORE_NAMED_SCAN_V1, false, &namedScan, nullptr, nullptr, nullptr);
        }
        coreProvider->callPlatformFunction(MTK_CORE_REPEAT_SCAN_V1, false, &repeatScan, nullptr, nullptr, nullptr);
        coreProvider->callPlatformFunction(MTK_CORE_HOME_NOISE_V1, false, &homeNoise, nullptr, nullptr, nullptr);
        coreProvider->callPlatformFunction(MTK_CORE_ASSOCIATION_PHY_V1, false, &currentPhy, nullptr, nullptr, nullptr);
        mtk_core_eht_link_fn eht = nullptr;
        ehtSupported = currentPhy && coreProvider->callPlatformFunction(
            MTK_CORE_EHT_LINK_V1, false, &eht, nullptr, nullptr, nullptr) == kIOReturnSuccess && eht;
        uint32_t owe = 0;
        oweSupported = coreProvider->callPlatformFunction(MTK_CORE_OWE_JOIN_V1, false, &owe, nullptr,
                                                          nullptr, nullptr) == kIOReturnSuccess && owe == 1;
        const mtk_sae_menu_ops *menu = nullptr;
        if (coreProvider->callPlatformFunction(MTK_CORE_SAE_MENU_V1, false, &menu, nullptr, nullptr, nullptr) == kIOReturnSuccess &&
            menu && menu->derive && menu->join) menuSae = menu;
        const auto *countryArg = OSDynamicCast(OSString, coreProvider->getProperty("MtkBootCountry"));
        bootCountryConfigured = countryArg && countryArg->getLength() == 2;
        uint8_t observed = 0;
        if (coreProvider->callPlatformFunction(MTK_CORE_ATTACH_RF3, false, &observed, nullptr, nullptr, nullptr) == kIOReturnSuccess)
            attachRf3 = observed == 1;
        ops6 = &v7->v6;
        ops5 = &ops6->v5;
        ops4 = &ops5->v4;
        ops = &ops4->v3;
    } else {
        core = nullptr;
    }
    if (!ops && coreProvider->callPlatformFunction(MTK_CORE_OPS_V6, false, (void *)&ops6, &core, nullptr, nullptr) == kIOReturnSuccess &&
        ops6 && core && ops6->v5.v4.v3.v2.v1.version == MTK_CORE_API_V6 && ops6->v5.v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v6)) {
        ops5 = &ops6->v5;
        ops4 = &ops5->v4;
        ops = &ops4->v3;
    } else if (!ops) {
        ops6 = nullptr;
        core = nullptr;
    }
    if (!ops &&
        coreProvider->callPlatformFunction(MTK_CORE_OPS_V5, false, (void *)&ops5, &core, nullptr, nullptr) == kIOReturnSuccess &&
        ops5 && core && ops5->v4.v3.v2.v1.version == MTK_CORE_API_V5 && ops5->v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v5)) {
        ops4 = &ops5->v4;
        ops = &ops4->v3;
    } else if (!ops) {
        ops5 = nullptr;
        core = nullptr;
    }
    if (!ops) {
        if (coreProvider->callPlatformFunction(MTK_CORE_OPS_V4, false, (void *)&ops4, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops4 && core && ops4->v3.v2.v1.version == MTK_CORE_API_V4 && ops4->v3.v2.v1.size >= sizeof(mtk_core_ops_v4)) {
            ops = &ops4->v3;
        } else {
            ops4 = nullptr;
            core = nullptr;
        }
    }
    if (!ops && (coreProvider->callPlatformFunction(MTK_CORE_OPS_V3, false, (void *)&ops, &core, nullptr, nullptr) != kIOReturnSuccess ||
                 !ops || !core || ops->v2.v1.version != MTK_CORE_API_V3 || ops->v2.v1.size < sizeof(mtk_core_ops_v3))) {
        nativeTrace(this, "ctl:no core ops v3");
        MtkWlanNativeProvider::decline(coreProvider, "no core ops v3");
        return false;
    }
    nativeTrace(this, "ctl:core ops v%u", ops->v2.v1.version);
    if (ops->v2.v1.get_mac(core, mac) != 0) {
        nativeTrace(this, "ctl:no station address");
        MtkWlanNativeProvider::decline(coreProvider, "no station address");
        return false;
    }
    provLoop = coreProvider->getWorkLoop();
    if (provLoop) provLoop->retain();
    if (provLoop && ops->v2.v1.version == MTK_CORE_API_V7) {
        rf3ReadGate = IOCommandGate::commandGate(this, gatedRf3Snapshot);
        if (rf3ReadGate && provLoop->addEventSource(rf3ReadGate) != kIOReturnSuccess) {
            rf3ReadGate->release();
            rf3ReadGate = nullptr;
        }
    }
    if (requestedCountry() && ops5 && provLoop) {
        int rc = -2;
        provLoop->runAction(&MtkWlanNative::gatedSetCountry, this, &rc, nullptr, nullptr, nullptr);
    }
    if (bootCountryConfigured) {
        mtk_rf3_channels initial = {};
        Rf3Read status;
        tryRf3Snapshot(initial, status);
    }
    if (!createWorkQueue()) { nativeTrace(this, "ctl:no work queue"); MtkWlanNativeProvider::decline(coreProvider, "no work queue"); return false; }
    nativeTrace(this, "ctl:work queue ok");
    if (!makeLogger(coreProvider)) { nativeTrace(this, "ctl:no logger"); MtkWlanNativeProvider::decline(coreProvider, "no logger"); return false; }
    nativeTrace(this, "ctl:logger ok");
    if (!makeFaultReporter(coreProvider)) { nativeTrace(this, "ctl:no fault reporter"); MtkWlanNativeProvider::decline(coreProvider, "no fault reporter"); return false; }
    nativeTrace(this, "ctl:fault reporter ok; base start begin");
    IOWorkLoop *startLoop = getWorkLoop();
    if (!super::start(bridgeService)) {
        nativeTrace(this, "ctl:IO80211Controller::start failed");
        MtkWlanNativeProvider::decline(coreProvider, "IO80211Controller::start failed");
        return false;
    }
    IOCommandGate *baseGate = getCommandGate();
    const auto loopName = [this](IOWorkLoop *loop) -> const char * {
        if (!loop) return "none";
        if (loop == provLoop && loop == wq) return "shared";
        if (loop == provLoop) return "core";
        if (loop == wq) return "wifi";
        return "other";
    };
    char loopOwners[112];
    snprintf(loopOwners, sizeof(loopOwners), "gate=%s base=%s start=%s running=%s parent=%s hardware=%s",
             baseGate ? "present" : "missing", loopName(baseGate ? baseGate->getWorkLoop() : nullptr),
             loopName(startLoop), loopName(getWorkLoop()), loopName(bridge->getWorkLoop()), loopName(provLoop));
    setProperty("MtkNativeLoopOwners", loopOwners);
    nativeTrace(this, "ctl:base start ok");
    if (ops->v2.v1.version == MTK_CORE_API_V7) {
        int legacy = 0;
        if (PE_parse_boot_argn("mtkawdlselfcreate", &legacy, sizeof(legacy)) && legacy)
            scheduleAwdlCreate();
    }
    // The inherited Skywalk media getter reads this dictionary; without it the BSD client's SIOCGIFXMEDIA fails with EIO.
    // Automatic Wi-Fi selection only; no link is claimed here.
    OSDictionary *media = OSDictionary::withCapacity(1);
    IONetworkMedium *automatic = IONetworkMedium::medium(kIOMediumIEEE80211Auto, 0);
    bool mediaOK = media && automatic && IONetworkMedium::addMedium(media, automatic) && publishMediumDictionary(media) &&
                   setSelectedMedium(automatic);
    rel(automatic);
    rel(media);
    nativeTrace(this, "ctl:media auto=%u", mediaOK);
    // 25G241's System Information checks IOVendor on the IO80211Controller
    // that owns the BSD interface. The intermediate provider is a separate node.
    setProperty("IOVendor", "Apple");
    setProperty("IOModel", hardwareModel);
    setProperty("MtkNativeVersion", MTK_NATIVE_VERSION);
    registerService();
    OSBoolean *withIf = OSDynamicCast(OSBoolean, bridge->getProperty("MtkNativeInterface"));
    uint32_t wantIf = withIf && withIf->isTrue();
    PE_parse_boot_argn("mtknativeif", &wantIf, sizeof(wantIf));
    if (!mediaOK || !wantIf) {
        nativeTrace(this, "ctl:controller only (%s)", mediaOK ? "no interface requested" : "no media dictionary");
        MtkWlanNativeProvider::decline(coreProvider, mediaOK ? "controller only, no interface requested" : "controller only, no media dictionary");
        return true;
    }
    // debug only: mtknativedelay=<ms> holds the interface start back, to prove the claim covers a slow Apple start
    uint32_t delayMs = 0;
    PE_parse_boot_argn("mtknativedelay", &delayMs, sizeof(delayMs));
    if (delayMs) {
        if (delayMs > 60000) delayMs = 60000;
        nativeTrace(this, "ctl:delay %u ms", delayMs);
        IOSleep(delayMs);
    }
    if (!makeInterface()) {
        nativeTrace(this, "ctl:interface failed, controller stays up");
        MtkWlanNativeProvider::decline(coreProvider, "interface start failed");
    }
    return true;
}

// Mirrors AppleBCMWLANCore::createSkywalkInterface: object -> attachInterface -> RegistrationInfo -> interface start (which
// registers pool and queues) -> detachInterface on failure. Role 1 is the primary station interface; the BSD unit is left to
// Apple's IOSkywalkLegacyEthernet shim (its probe refuses a provider that already carries IOInterfaceUnit).
bool MtkWlanNative::makeInterface() {
    MtkWlanNativeIf *ifc = MtkWlanNativeIf::withController(this, 0, 1);
    nativeTrace(this, "mk:withController=%s", ifc ? "ok" : "null");
    if (!ifc) return false;
    bool att = attachInterface(ifc, this);
    nativeTrace(this, "mk:attachInterface=%d", att);
    if (!att) { ifc->release(); return false; }
    uint8_t block[0x130];
    bzero(block, sizeof(block));
    IOSkywalkEthernetInterface::RegistrationInfo *info = (IOSkywalkEthernetInterface::RegistrationInfo *)block;
    ifc->initRegistrationInfo(info, 1, 0x130);
    // What createSkywalkInterface writes after initRegistrationInfo (24H32 reading, RegistrationInfo unchanged on 25G241 per
    // the dump README): +0x14 = 2, MAC at +0x108, +0x24 = +0x28 = 0x80, +0xc = 3, +0x3c (u16) = 0x40 headroom, +0x10 = 1 for
    // role 1. No BSD prefix / unit for role 1 (+0x38 stays 0xFFFFFFFF from initRegistrationInfo).
    put<uint32_t>(block, 0x14, 2);
    memcpy(block + 0x108, mac, 6);
    put<uint32_t>(block, 0x24, 0x80);
    put<uint32_t>(block, 0x28, 0x80);
    put<uint32_t>(block, 0x0c, 3);
    put<uint16_t>(block, 0x3c, 0x40);
    put<uint32_t>(block, 0x10, 1);
    if (!ifc->startWithInfo(this, info)) {
        nativeTrace(this, "mk:startWithInfo failed");
        detachInterface(ifc, false);
        ifc->release();
        return false;
    }
    nativeTrace(this, "mk:startWithInfo ok");
    // Only now start the CoreCapture pipes and streams (N-143: a fault report completing on an unstarted data pipe panics in
    // CCDataPipe::enqueueBlob; N-144: starting them before the interface registered its callbacks took the native front end
    // past the core's 15 s fallback and the Ethernet front end won). The core has its callbacks at this point.
    startCapturePipes(coreProvider);
    iface = ifc;
    // AppleBCMWLANCore::setupDriver clears the deferral on its interface (removeProperty IODeferBSDAttach + registerService),
    // which lets IOSkywalkNetworkBSDClient attach and name the BSD interface.
    IOReturn dr = ifc->deferBSDAttach(false);
    nativeTrace(this, "mk:deferBSDAttach(false)=%x", dr);
    return true;
}

void MtkWlanNative::dropInterface() {
    if (!iface) return;
    MtkWlanNativeIf *ifc = iface;
    iface = nullptr;
    detachInterface(ifc, false);
    ifc->release();
}

void MtkWlanNative::stop(IOService *provider) {
    dropInterface();
    super::stop(provider);
}

void MtkWlanNative::free() {
    dropInterface();
    rel(fault);       fault = nullptr;
    rel(ccFault);     ccFault = nullptr;
    rel(dataStream);  dataStream = nullptr;
    rel(dataPipe);    dataPipe = nullptr;
    rel(logStream);   logStream = nullptr;
    rel(logPipe);     logPipe = nullptr;
    if (rf3ReadGate) {
        provLoop->removeEventSource(rf3ReadGate);
        rf3ReadGate->release();
        rf3ReadGate = nullptr;
    }
    rel(provLoop);    provLoop = nullptr;
    IO80211WorkQueue *wifi = wq;
    IOService *backend = coreProvider;
    super::free();
    rel(wifi);
    rel(backend);
}

// ---- work queue and loops ------------------------------------------------------------------------------------------------

bool MtkWlanNative::createWorkQueue() {
    return wq != nullptr;
}

IO80211WorkQueue *MtkWlanNative::getWorkQueue() const {
    return wq;
}

IOWorkLoop *MtkWlanNative::getWorkLoop() const {
    return wq;
}

CCLogStream *MtkWlanNative::getLogger() const {
    return (CCLogStream *)logStream;
}

IO80211FaultReporter *MtkWlanNative::getFaultReporterFromDriver() {
    return fault;
}

IOReturn MtkWlanNative::selectMedium(const IONetworkMedium *medium) {
    if (!medium || medium->getType() != kIOMediumIEEE80211Auto) return kIOReturnUnsupported;
    return setSelectedMedium(medium) ? kIOReturnSuccess : kIOReturnError;
}

IOReturn MtkWlanNative::getHardwareAddress(IOEthernetAddress *address) {
    if (!address) return kIOReturnBadArgument;
    memcpy(address, mac, 6);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNative::newUserClient(task_t task, void *securityID, UInt32 type, OSDictionary *properties, IOUserClient **handler) {
    nativeCall(this, 'U', type);
    return super::newUserClient(task, securityID, type, properties, handler);
}

// ---- requests ------------------------------------------------------------------------------------------------------------

int MtkWlanNative::isCommandProhibited(int cmd) {
    // The WCL query and the probe that precedes it can both hold framework gates.
    if (ops && ops->v2.v1.version == MTK_CORE_API_V7 &&
        (cmd == 0x0c || cmd == 0x216 || cmd == 0x1b || cmd == 0xfe || cmd == 0xcf || cmd == 0x1c1)) {
        nativeTryCall('I', static_cast<uint32_t>(cmd));
        return 0;
    }
    if (awdlFamilyCmd((unsigned long)cmd)) {
        recordAwdlCmd((uint32_t)cmd);
    }
    nativeCall(this, 'I', (uint32_t)cmd);
    if (commandAllowed(cmd)) return 0;
    noteRejected(cmd);
    if ((++rejected & 63) == 1) {
        setProperty("MtkNativeRejected", (uint64_t)rejected, 32);
        publishRejected();
    }
    return kProhibited;
}

// Keep the full 32-bit command values the Family probes with for the AWDL family,
// so the apple80211 code <-> driver slot mapping can be built (16-bit is not enough).
void MtkWlanNative::recordAwdlCmd(uint32_t cmd) {
    for (unsigned i = 0; i < awdlFullCnt; i++)
        if (awdlFull[i] == cmd) return;
    if (awdlFullCnt < 24) awdlFull[awdlFullCnt++] = cmd;
    char s[256];
    size_t n = 0;
    for (unsigned i = 0; i < awdlFullCnt; i++)
        n += snprintf(s + n, sizeof(s) - n, "%s%08x", i ? " " : "", awdlFull[i]);
    setProperty("MtkNativeAwdlFull", s);
}

// Keep a small per-code histogram of the requests the front end refuses, so the next
// feature pass can implement the ones userland actually asks for instead of guessing.
void MtkWlanNative::noteRejected(int cmd) {
    uint16_t code = (uint16_t)(cmd & 0xffff);
    for (unsigned i = 0; i < sizeof(rejCodes) / sizeof(rejCodes[0]); i++) {
        if (rejCodes[i].count && rejCodes[i].code == code) {
            if (rejCodes[i].count != 0xffff) rejCodes[i].count++;
            return;
        }
    }
    for (unsigned i = 0; i < sizeof(rejCodes) / sizeof(rejCodes[0]); i++) {
        if (!rejCodes[i].count) { rejCodes[i].code = code; rejCodes[i].count = 1; return; }
    }
}

void MtkWlanNative::publishRejected() {
    RejCode sorted[16];
    memcpy(sorted, rejCodes, sizeof(sorted));
    for (unsigned i = 0; i < sizeof(sorted) / sizeof(sorted[0]); i++)
        for (unsigned k = i + 1; k < sizeof(sorted) / sizeof(sorted[0]); k++)
            if (sorted[k].count > sorted[i].count) { RejCode t = sorted[i]; sorted[i] = sorted[k]; sorted[k] = t; }
    char s[240];
    size_t n = 0;
    for (unsigned i = 0; i < sizeof(sorted) / sizeof(sorted[0]) && sorted[i].count && n + 20 < sizeof(s); i++)
        n += snprintf(s + n, sizeof(s) - n, "%s%04x:%u", i ? " " : "", sorted[i].code, sorted[i].count);
    setProperty("MtkNativeRejectedCodes", n ? s : "none");
}

// AWDL probe: does the Family ever ask this controller to create/enable a virtual
// (awdl/concurrency) interface? Log only; behaviour is the base class's.
IOReturn MtkWlanNative::enableVirtualInterface(IO80211VirtualInterface *v) {
    nativeTrace(this, "vif:enable %p", v);
    return super::enableVirtualInterface(v);
}
IOReturn MtkWlanNative::disableVirtualInterface(IO80211VirtualInterface *v) {
    nativeTrace(this, "vif:disable %p", v);
    return super::disableVirtualInterface(v);
}
IO80211VirtualInterface *MtkWlanNative::createVirtualInterface(ether_addr *mac, uint32_t type) {
    // The Family's vif factory (slot 445). wifip2pd asks for an AWDL interface
    // only when getCARD_CAPABILITIES reported the capability; the answer here is
    // what the Family keeps and drives the 63 IO80211AWDLProtocol slots on.
    // Role 6 = AWDL (apple80211_virtual_interface_type: P2P_DEVICE=3 .. AWDL=6,
    // SOFT_AP=7). Reference: ForbiddenItlwm AirportItlwm.hpp:123 / V2.cpp:909 --
    // the base class's own factory returns nullptr, so a driver that wants AWDL
    // has to hand its subclass back instead of a status code.
    setProperty("MtkVifCreateType", type, 32);
    if (mac) {
        uint8_t m[6] = {0};
        memcpy(m, mac, sizeof(m));
        char a[13];
        snprintf(a, sizeof(a), "%02x%02x%02x%02x%02x%02x",
                 m[0], m[1], m[2], m[3], m[4], m[5]);
        setProperty("MtkVifCreateMac", a);
    }
    nativeTrace(this, "vif:create type=0x%x", type);
    if (type == 6 && !awdlIface) {
        ether_addr a = {};
        if (mac) memcpy(&a, mac, sizeof(a));
        else {
            read_random(&a, sizeof(a));                    // per-interface privacy identity
            ((uint8_t *)&a)[0] = (((uint8_t *)&a)[0] & 0xfc) | 2;   // locally administered, unicast
        }
        MtkAwdlInterface *vif = OSTypeAlloc(MtkAwdlInterface);
        if (vif && vif->init(this, &a, type, "awdl")) {
            awdlIface = vif;
            setProperty("MtkVifCreateResult", "awdl");
            IOLog("MtkWlanNative: handing the Family a role-6 AWDL interface\n");
            return vif;                                    // the Family owns it from here
        }
        if (vif) vif->release();
        setProperty("MtkVifCreateResult", "awdl-failed");
        return nullptr;
    }
    IO80211VirtualInterface *r = super::createVirtualInterface(mac, type);
    setProperty("MtkVifCreateResult", r ? "base" : "base-null");
    return r;
}
// The Family's actual awdl0 request (IO80211InfraProtocol slot 558). Before this existed the
// generated stub answered ENOTSUP, so the Family never got as far as the createVirtualInterface
// factory and no AWDL object was ever handed over -- measured: I:5e=4 requests, zero vif: traces.
// Flow taken from ForbiddenItlwm, the only third-party AWDL implementation verified on hardware
// (AirportItlwmSkywalkInterface.cpp setVIRTUAL_IF_CREATE): the base class's attachVirtualInterface
// allocates through this controller's createVirtualInterface override, and the driver then starts
// the object itself so its Skywalk registration creates the BSD interface.
IOReturn MtkWlanNative::familyVirtualIfCreate(struct apple80211_virt_if_create_data *d) {
    if (!d) { setProperty("MtkVifCreateResult", "bad-argument"); return kIOReturnBadArgument; }
    setProperty("MtkVifReqVersion", d->version, 32);
    setProperty("MtkVifReqRole", d->role, 32);
    // Record the name the Family proposed before touching the field: it is an in/out buffer and we
    // used to overwrite it with "" whenever our own name was not readable yet, which told the Family
    // the new interface has no name at all.
    d->bsd_name[sizeof(d->bsd_name) - 1] = 0;
    setProperty("MtkVifReqBsdName", (const char *)d->bsd_name);
    // Role 6 = APPLE80211_VIF_AWDL. Any other role is a virtual interface this driver does not
    // provide; answer ENOTSUP the way Apple's driver does for a request it cannot serve.
    if (d->role != 6) { setProperty("MtkVifCreateResult", "role-unsupported"); return kIOReturnUnsupported; }
    if (awdlIface && awdlStarted) {
        awdlIface->enableForFamilyCreation();
        const char *n = awdlIface->getBSDName();
        if (n && n[0]) strlcpy((char *)d->bsd_name, n, sizeof(d->bsd_name));
        setProperty("MtkVifBsdName", n ? n : "(null)");
        setProperty("MtkVifCreateResult", "already-created");
        return kIOReturnSuccess;
    }
    ether_addr a = {};
    memcpy(a.octet, d->mac, sizeof(a.octet));
    IO80211VirtualInterface *out = nullptr;
    IOReturn r = attachVirtualInterface(&out, &a, d->role, false);
    setProperty("MtkVifAttachRc", (uint32_t)r, 32);
    if (r != kIOReturnSuccess) { setProperty("MtkVifCreateResult", "attach-failed"); return r; }
    if (!awdlIface) awdlIface = OSDynamicCast(MtkAwdlInterface, out);
    if (!awdlIface) {
        // The base allocated something that is not our subclass: the factory was not reached.
        setProperty("MtkVifCreateResult", "not-our-object");
        nativeTrace(this, "vif:create returned a base object %p", out);
        return kIOReturnError;
    }
    if (!awdlStarted) {
        if (!awdlIface->start(this)) { setProperty("MtkVifCreateResult", "start-failed"); return kIOReturnError; }
        awdlStarted = true;
    }
    // The Family asked for role 6 itself, so let the protocol object record and echo its
    // configuration instead of answering ENOTSUP. Without this the vif exists but every AWDL
    // selector is refused, which is exactly the state measured on 0.4.16d7 (`MtkAwdlSlotCalls = 1`,
    // `MtkAwdlSlotLast = getAWDL_SYNC_ENABLED`, `MtkAwdlConfigState = disabled`).
    awdlIface->enableForFamilyCreation();
    const char *n = awdlIface->getBSDName();
    if (n && n[0]) strlcpy((char *)d->bsd_name, n, sizeof(d->bsd_name));
    setProperty("MtkVifBsdName", n ? n : "(null)");
    setProperty("MtkVifCreateResult", "created");
    nativeTrace(this, "vif:family create role=6 -> %s", n ? n : "(null)");
    return kIOReturnSuccess;
}

IOReturn MtkWlanNative::attachVirtualInterface(IO80211VirtualInterface **v, ether_addr *mac, uint32_t type, bool attach) {
    setProperty("MtkVifAttachType", type, 32);
    setProperty("MtkVifAttachFlag", attach ? 1 : 0, 32);
    nativeTrace(this, "vif:attach type=0x%x attach=%d", type, attach);
    IOReturn r = super::attachVirtualInterface(v, mac, type, attach);
    setProperty("MtkVifAttachResult", (uint32_t)r, 32);
    return r;
}
IOReturn MtkWlanNative::detachVirtualInterface(IO80211VirtualInterface *v, bool detach) {
    nativeTrace(this, "vif:detach %p", v);
    return super::detachVirtualInterface(v, detach);
}

IOReturn MtkWlanNative::handleCardSpecific(IO80211SkywalkInterface *i, unsigned long cmd, void *buf, bool set) {
    unsigned c = (unsigned)(cmd & 0xffff);
    // E-4 experiment B (2026-11-07): HE_CAPABILITY (0x23a, Wi-Fi 6/802.11ax) has no
    // controller vtable slot - the Family asks it card-specific. AppleBCMWLANCoreMac
    // answers there; its parser (kc reverse) copies reply bytes at +4/+8/+0xc/+0x10
    // into the HE state, so declare HE with non-zero fields at those anchors.
    // Live probe: PHYMODE_SUPPORTED=0x9F (no 0x100) while a real Mac reports ax -
    // this reply is the missing HE declaration in the Family's aggregation.
    if (!set && c == 0x23a && buf) {
        uint8_t *d = (uint8_t *)buf;
        bzero(d, 0x40);
        put<uint32_t>(d, 0, 1);        // version
        d[0x04] = 0x11;                // HE MAC capability bytes (MT7925-class)
        d[0x08] = 0x1b;                // HE PHY capabilities: 160MHz, HE-MCS 0-11
        d[0x0c] = 0x01;
        d[0x10] = 0x01;
        nativeTrace(this, "he:card HE_CAPABILITY answered");
        return kIOReturnSuccess;
    }
    if (awdlFamilyCmd(cmd)) {
        awdlSeen++;
        if ((awdlSeen & 1) == 1) {
            nativeTrace(this, "awdl:card cmd 0x%x %s (#%u)", c, set ? "set" : "get", awdlSeen);
            setProperty("MtkNativeAwdlRequests", awdlSeen, 32);
        }
    }
    nativeCall(this, 'H', (uint32_t)cmd | (set ? 0x80000000u : 0));
    return kIOReturnUnsupported;
}

// apple80211_version_data (apple80211_ioctl.h, userland ABI): u32 version, u16 string_len, char string[256]
namespace {
IOReturn fillVersion(apple80211_version_data *data, const char *text) {
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    size_t n = strlen(text);
    if (n > 255) n = 255;
    put<uint32_t>(d, 0, 1);
    put<uint16_t>(d, 4, (uint16_t)n);
    memcpy(d + 6, text, n);
    d[6 + n] = 0;
    return kIOReturnSuccess;
}
} // namespace

IOReturn MtkWlanNative::getDRIVER_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) {
    nativeCall(this, 'C', 0x2b);
    return fillVersion(d, "MtkWlanNative " MTK_NATIVE_VERSION);
}

IOReturn MtkWlanNative::getHARDWARE_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) {
    nativeCall(this, 'C', 0x2c);
    return fillVersion(d, hardwareModel);
}

// 25G241 WCLConfigManager loads a seven-byte platform record. Its first byte
// is the RF3 hardware capability, independent of local channel permission.
IOReturn MtkWlanNative::getPLATFORM_CONFIG(IO80211SkywalkInterface *interface, apple80211_platform_config *data) {
    if (!ops || ops->v2.v1.version != MTK_CORE_API_V7)
        return super::getPLATFORM_CONFIG(interface, data);
    nativeTryCall('C', 0x216);
    if (!data) return kIOReturnBadArgument;
    auto *bytes = reinterpret_cast<uint8_t *>(data);
    bzero(bytes, 7);
    bytes[0] = sixHardwareReady(0x216);
    return kIOReturnSuccess;
}

bool MtkWlanNative::sixHardwareReady(unsigned slot) {
    // Both WCL hardware queries describe this provider, even when its workloop is busy.
    if (attachRf3) {
        noteRf3Reply(slot, Rf3Read::Attach, MTK_RF3_HW_READY, 1);
        return true;
    }
    mtk_rf3_channels snapshot = {};
    Rf3Read status;
    const bool ok = tryRf3Snapshot(snapshot, status);
    const bool ready = ok && (snapshot.flags & MTK_RF3_HW_READY);
    noteRf3Reply(slot, status, ok ? snapshot.flags : 0, ready);
    return ready;
}

bool MtkWlanNative::tryRf3Snapshot(mtk_rf3_channels &snapshot, Rf3Read &status) {
    status = Rf3Read::NoGate;
    if (!rf3ReadGate) return false;
    const uint16_t before = __atomic_load_n(&rf3OsCountry, __ATOMIC_ACQUIRE);
    snapshot.size = sizeof(snapshot);
    const IOReturn rc = rf3ReadGate->attemptCommand(&snapshot);
    if (rc != kIOReturnSuccess) {
        status = rc == kIOReturnCannotLock ? Rf3Read::Busy : Rf3Read::Error;
        return false;
    }
    status = Rf3Read::Ok;
    const uint16_t after = __atomic_load_n(&rf3OsCountry, __ATOMIC_ACQUIRE);
    const uint16_t cc = uint16_t(snapshot.country[0] << 8 | snapshot.country[1]);
    if (!(snapshot.flags & MTK_RF3_BOOT_COUNTRY) && (before != after || (after && after != cc))) {
        // A setter may be waiting for this same core gate. Never expose its
        // predecessor's region while waiting for the core to finish applying it.
        status = Rf3Read::Revoked;
        snapshot.count = 0;
        snapshot.flags &= MTK_RF3_HW_READY;
    }
    return true;
}

IOReturn MtkWlanNative::gatedRf3Snapshot(OSObject *owner, void *data, void *, void *, void *) {
    auto *self = OSDynamicCast(MtkWlanNative, owner);
    auto *snapshot = static_cast<mtk_rf3_channels *>(data);
    if (!self || !self->ops || !self->core || !snapshot) return kIOReturnBadArgument;
    const auto *table = self->ops;
    if (table->v2.v1.version != MTK_CORE_API_V7 || table->v2.v1.size < sizeof(mtk_core_ops_v7))
        return kIOReturnNotReady;
    const auto *v7 = reinterpret_cast<const mtk_core_ops_v7 *>(table);
    const bool readable = v7->get_rf3_channels && !v7->get_rf3_channels(self->core, snapshot) &&
                          snapshot->size == sizeof(*snapshot);
    // These reads are serialized by the provider's gate. Publish one complete
    // word for the controller getter and IORegistry without a cross-workloop wait.
    uint32_t authority = 0;
    const uint16_t cc = uint16_t(snapshot->country[0] << 8 | snapshot->country[1]);
    const uint16_t requested = self->requestedCountry();
    const bool boot = (snapshot->flags & MTK_RF3_BOOT_COUNTRY) != 0;
    if (readable && MtkNativeChannels::currentCountry(*snapshot) && (boot || !requested || cc == requested))
        authority = uint32_t(boot ? MTK_RF3_BOOT_COUNTRY : MTK_RF3_OS_CONFIRMED) << 16 | cc;
    if (__atomic_exchange_n(&self->rf3CountryAuthority, authority, __ATOMIC_ACQ_REL) != authority)
        self->rf3Evidence.updated();
    return readable ? kIOReturnSuccess : kIOReturnNotReady;
}

// apple80211_capability_data: u32 version at +0, then a capability bit array. Only what Apple's own handler stores without
// consulting chip state is reported (AppleBCMWLANCore::getCARD_CAPABILITIES, re-read in the 25G241 dump: the constant stores
// and the two unconditional ORs; the bits it sets when BCM firmware feature flags are absent are set too, since there is no
// BCM feature table here). Every bit Apple derives from firmware, chip revision or radio state stays clear.
IOReturn MtkWlanNative::getCARD_CAPABILITIES(IO80211SkywalkInterface *, apple80211_capability_data *data) {
    nativeTryCall('C', 0x0c);
    // Preserve the explicit debug fallback. On V7 it is armed from start()
    // so WCL callers never allocate or publish state while querying capabilities.
    if (!ops || ops->v2.v1.version != MTK_CORE_API_V7) {
        int legacy = 0;
        if (PE_parse_boot_argn("mtkawdlselfcreate", &legacy, sizeof(legacy)) && legacy)
            scheduleAwdlCreate();
    }
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    bzero(d, 0x18);
    put<uint32_t>(d, 0x00, 1);
    d[0x04] = 0x6f;
    d[0x05] = 0xe6;
    d[0x06] = 0xbd;                                         // PHY-mode feature word from Apple's Wi-Fi 6E driver
    d[0x07] = 0xa5;                                         // capabilities[3]: bit5 (dual-band) already set
    // Capability 32 authorizes a role-6 AWDL interface. The current V7 core
    // cannot grant AWDL radio windows. Preserve older providers' capability answer.
    if (ops && ops->v2.v1.version < MTK_CORE_API_V7) d[0x08] |= 0x01;
    // Bit 0x08 of byte 0x09 is the HE/802.11ax capability in AppleBCMWLANCore's
    // getCARD_CAPABILITIES (set there when chip version >= 0x80 and the HE flag is on).
    d[0x09] = 0x40 | 0x01 | 0x08;
    // 25G241 airportd starts its host locale manager when card capability 47 is present.
    // Advertise only the verified V7 path that accepts its real COUNTRY_CODE setter.
    if (ops && ops->v2.v1.version == MTK_CORE_API_V7 && ops5 && ops5->set_country && provLoop)
        d[0x09] |= 0x80;
    d[0x0a] = 0x04;
    d[0x0c] = 0x01;
    d[0x0d] = 0x02;
    // AppleSunriseWLAN's Wi-Fi 6E PHY-mode words. Tested to see whether CoreWiFi
    // derives supportedPHYModes/maxPHYModeDescription from them; it still reports
    // 802.11ac for the active link (the CWFInterface value comes from its own
    // IOReport/PHY-state path). The SAE capability is handled separately below.
    d[0x0e] = 0xbb;
    // E-4 experiment A (2026-11-07): set the ax bit (0x100, bit8) in this PHY word
    // pair. The live 26.7.2 probe shows the family aggregates PHYMODE_SUPPORTED=0x9F
    // (a/b/g/n/ac) and PHYMODE_ACTIVE=0x80 into the APPLE80211_IOC_PHY_MODE(0x0E)
    // reply, so ax display requires this bit. The 0x06/0x07 pair already carries
    // bit8 while supported still lacks ax, so the aggregating reader is this word.
    d[0x0f] = 0x18 | 0x01;                                  // +0x100 (802.11ax)
    // WCLDeviceConfiguration::is6GSupported tests byte 0xca7 in the
    // card capability record cached at 0xc98. Country-specific ability is
    // obtained independently from WCL_CHANNELS_INFO's trailing byte.
    if (sixHardwareReady(0xc)) {
        d[0x0f] |= 0x40;
        // 25G241 getCARD_CAPABILITIES maps BCM feature 0x60 (checkForOWESupport)
        // to capability 96. Publish it only with the corresponding core join path.
        if (oweSupported) d[0x10] |= 0x01;
        // 25G241 BCM feature 0x41 is the ordinary WPA3-SAE capability.
        // This record is cached before the OS country may be known. The
        // selected BSS and the current domain are rechecked on each join.
        if (menuSae) {
            // Apple80211Associate2 requires both MFP and SAE for WPA3.
            // The station installs the IGTK and uses BIP-CMAC-128.
            d[0x0a] |= 0x01;
            d[0x0d] |= 0x08;
        }
    }
    // 25G241 caches the supported-PHY mask when the firmware first becomes available.
    d[0x15] = 0x80 | (ehtSupported ? 0x10 : 0);
    if ((!ops || ops->v2.v1.version != MTK_CORE_API_V7) && !capsTraced) {
        capsTraced = true;
        nativeTrace(this, "ioctl:CARD_CAPABILITIES answered");
    }
    return kIOReturnSuccess;
}

// apple80211_power_data: [+4] = 1, [+8] = the power state; the state is what userland last set (the radio is the core's)
IOReturn MtkWlanNative::getPOWER(IO80211SkywalkInterface *, apple80211_power_data *data) {
    nativeCall(this, 'C', 0x13);
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    put<uint32_t>(d, 0x04, 1);
    put<uint32_t>(d, 0x08, powerState);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNative::setPOWER(IO80211SkywalkInterface *, apple80211_power_data *data) {
    nativeCall(this, 'C', 0x80000013);
    if (!data) return kIOReturnBadArgument;
    uint32_t want;
    memcpy(&want, (const uint8_t *)data + 8, sizeof(want));
    if (want != powerState) {
        powerState = want;
        nativeTrace(this, "ioctl:setPOWER=%u (recorded only)", want);
    }
    return kIOReturnSuccess;
}

// apple80211_country_code_data: three bytes at +4
IOReturn MtkWlanNative::getCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *data) {
    nativeCall(this, 'C', 0x33);
    if (!data) return kIOReturnBadArgument;
    // Keep OS input separate: the Family may call this from a notification
    // inside its interface gate. Only an acknowledged boot domain overrides it.
    uint16_t cc = requestedCountry();
    if (hasBootCountry()) {
        const uint32_t authority = __atomic_load_n(&rf3CountryAuthority, __ATOMIC_ACQUIRE);
        cc = (authority >> 16) == MTK_RF3_BOOT_COUNTRY ? uint16_t(authority) : 0;
    }
    const uint8_t answer[] = {cc ? uint8_t(cc >> 8) : uint8_t('X'),
                              cc ? uint8_t(cc) : uint8_t('Z'), 0};
    memcpy((uint8_t *)data + 4, answer, sizeof(answer));
    return kIOReturnSuccess;
}

// the associated AP's Country element; report-only, the core's regulatory domain does not change
void MtkWlanNative::noteApCountry(const uint8_t cc[2]) {
    if (cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' || !memcmp(apCountry, cc, 2)) return;
    apCountry[0] = cc[0];
    apCountry[1] = cc[1];
    apCountry[2] = 0;
    nativeTrace(this, "country:AP says %c%c", cc[0], cc[1]);
}

IOReturn MtkWlanNative::setCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *data) {
    if (!data) return kIOReturnBadArgument;
    const uint8_t *d = (const uint8_t *)data + 4;
    const bool alpha2 = d[0] >= 'A' && d[0] <= 'Z' && d[1] >= 'A' && d[1] <= 'Z';
    const bool world = d[0] == '0' && d[1] == '0';
    const uint16_t requested = alpha2 || world ? uint16_t(d[0] << 8 | d[1]) : uint16_t('X' << 8 | 'Z');
    __atomic_store_n(&rf3OsCountry, requested, __ATOMIC_RELEASE);
    rf3Evidence.received(d);
    nativeTryCall('C', 0x80000033);
    int rc = -2;
    if (ops5 && core && provLoop)
        provLoop->runAction(&MtkWlanNative::gatedSetCountry, this, &rc, nullptr, nullptr, nullptr);
    nativeTrace(this, "ioctl:setCOUNTRY_CODE %c%c (core %d)", requested >> 8, requested & 0xff, rc);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNative::gatedSetCountry(OSObject *owner, void *rc, void *, void *, void *) {
    MtkWlanNative *self = OSDynamicCast(MtkWlanNative, owner);
    if (!self || !self->ops5 || !self->core) { *(int *)rc = -2; return kIOReturnSuccess; }
    const uint16_t requested = self->requestedCountry();
    const char raw[] = {char(requested >> 8), char(requested), 0};
    *(int *)rc = self->ops5->set_country(self->core, raw);
    self->rf3Evidence.sent(*(int *)rc);
    return kIOReturnSuccess;
}

IOReturn MtkWlanNative::setGET_DEBUG_INFO(IO80211SkywalkInterface *, apple80211_debug_command *) {
    nativeCall(this, 'C', 0x80000f00);
    return kIOReturnUnsupported;
}

// ── AWDL bring-up (2026-11-08) ────────────────────────────────────────────────
// Create a genuine IO80211VirtualInterface with role 6 (AWDL). The Family then
// instantiates its own IO80211AWDLPeerManager; CoreWiFi/airportd find it by the
// "IO80211VirtualInterfaceRole"="AWDL" property. Reference: REV/reference/mt7922-awdl/.
static void mtkAwdlCreateCb(thread_call_param_t p0, thread_call_param_t) {
    MtkWlanNative *self = (MtkWlanNative *)p0;
    if (self) self->createAwdlInterface();
}

void MtkWlanNative::scheduleAwdlCreate() {
    if (awdlCreateScheduled || awdlIface) return;
    awdlCreateScheduled = true;
    thread_call_t tc = thread_call_allocate(mtkAwdlCreateCb, this);
    if (!tc) { setProperty("MtkAwdlSchedule", "alloc-failed"); return; }
    // 60 s, not 5 s: creating the role-6 interface while the Family is still
    // bringing up the stack made the boot noticeably slower (observed ~3 min
    // to the progress screen). After the system settles it is cheap.
    uint64_t deadline = 0;
    clock_interval_to_deadline(60, NSEC_PER_SEC, &deadline);
    thread_call_enter_delayed(tc, deadline);
    setProperty("MtkAwdlSchedule", "armed+60s");
}

void MtkWlanNative::createAwdlInterface() {
    if (awdlIface) { setProperty("MtkAwdlCreate", "already"); return; }
    ether_addr a = {};
    read_random(&a, sizeof(a));                       // per-interface privacy identity
    ((uint8_t *)&a)[0] = (((uint8_t *)&a)[0] & 0xfc) | 2;   // locally administered, unicast
    MtkAwdlInterface *vif = OSTypeAlloc(MtkAwdlInterface);
    if (!vif) { setProperty("MtkAwdlCreate", "alloc-failed"); return; }
    if (!vif->init(this, &a, 6, "awdl")) {
        setProperty("MtkAwdlCreate", "init-failed");
        vif->release();
        return;
    }
    if (!vif->attach(this)) {
        setProperty("MtkAwdlCreate", "attach-failed");
        vif->release();
        return;
    }
    if (!vif->start(this)) {
        setProperty("MtkAwdlCreate", "start-failed");
        vif->detach(this);
        vif->release();
        return;
    }
    // Publish into the Family's network stack (the step that creates the BSD
    // interface). The reference notes this must happen after the pools exist.
    bool attached = attachVirtualIface((OSObject *)vif);
    setProperty("MtkAwdlAttachFamily", attached ? "ok" : "failed");
    awdlIface = vif;
    setProperty("MtkAwdlCreate", "published");
    IOLog("MtkAwdl: role-6 interface published\n");
}


// Called only on the interface timer. No RF3 getter publishes properties or logs.
void MtkWlanNative::publishRf3Evidence() {
    auto &e = rf3Evidence;
    const uint32_t revision = __atomic_load_n(&e.revision, __ATOMIC_ACQUIRE);
    if (e.published == revision) return;
    char text[640];
    const unsigned raw = e.read(e.lastInput);
    const unsigned normalized = __atomic_load_n(&rf3OsCountry, __ATOMIC_ACQUIRE);
    int used = snprintf(text, sizeof(text), "v1 setter %u raw %04x normalized %04x forwarded %u success %u lastRc %d",
                        e.read(e.setters), raw, normalized, e.read(e.forwarded), e.read(e.successes),
                        __atomic_load_n(&e.lastCoreRc, __ATOMIC_RELAXED));
    const char * const names[] = {"platform", "card", "sup", "hw", "channels", "wcl"};
    for (unsigned i = 0; i < 6; ++i) {
        if (used < 0 || size_t(used) >= sizeof(text)) return;
        const auto &q = e.queries[i];
        const unsigned last = e.read(q.last);
        const int added = snprintf(text + used, sizeof(text) - used, " %s %u,%u,%u,%u,%u,%u",
                                   names[i], e.read(q.calls), e.read(q.busy), e.read(q.positive),
                                   last & 0xff, (last >> 8) & 0xff, last >> 16);
        if (added < 0 || size_t(added) >= sizeof(text) - used) return;
        used += added;
    }
    uint32_t authority = __atomic_load_n(&rf3CountryAuthority, __ATOMIC_ACQUIRE);
    if (authority >> 16 == MTK_RF3_OS_CONFIRMED && normalized && uint16_t(authority) != normalized)
        authority = 0;
    const unsigned cc = authority ? uint16_t(authority) : 0x585a;
    const char *source = !authority ? "none" : (authority >> 16) == MTK_RF3_BOOT_COUNTRY ? "boot" : "os";
    char region[80];
    snprintf(region, sizeof(region), "raw %04x normalized %04x effective %c%c source %s",
             raw, normalized, cc >> 8, cc & 0xff, source);
    if (setProperty("MtkNativeCountryAuthority", region) && setProperty("MtkNative6Evidence", text))
        e.published = revision;
}
