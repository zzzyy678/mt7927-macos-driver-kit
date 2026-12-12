// <wtl> project: mtkwlan | file: src/MtkWlan.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W1 bring-up, following mt7925_pci_probe() in Linux mt76 v6.18 (mt7925/pci.c) and the
// ownership handshakes in mt792x_core.c (Copyright (C) 2023 MediaTek Inc., ISC):
//   memory + bus master on, BAR0 mapped, fw_own then drv_own, read chip ID and revision.
// Then W2/W3 (MtkFw.cpp): WFSYS reset, WFDMA rings, MSI, patch + RAM firmware download.
// 0.8.0 (W0): the core is a plain IOService with its own work loop; the Ethernet front end (MtkWlanEth)
// is created as a child in netStage() and shares that work loop.
// 0.9.0 (W1): no hard-coded SSID. After the firmware runs, hwInit() readies the station and netStage() starts
// the front end (link down) and the tick; the connection manager scans and joins from there. MtkAutoOpenSsids
// (Info.plist) lists the open networks it may join on its own; everything else comes through the user client.

#include "MtkWlan.hpp"
#include "MtkBootCountry.hpp"
#include "MtkCrypto.h"
#include <pexpert/pexpert.h>
#include <IOKit/IOMessage.h>

OSDefineMetaClassAndStructors(MtkWlan, IOService)

namespace {
// mt792x_regs.h / mt7925/regs.h
constexpr uint32_t MT_CONN_ON_LPCTL         = 0x7c060010;
constexpr uint32_t PCIE_LPCR_HOST_SET_OWN   = 1u << 0;
constexpr uint32_t PCIE_LPCR_HOST_CLR_OWN   = 1u << 1;
constexpr uint32_t PCIE_LPCR_HOST_OWN_SYNC  = 1u << 2;
constexpr uint32_t MT_CONN_ON_MISC          = 0x7c0600f0;
constexpr uint32_t MT_HW_CHIPID             = 0x70010200;
constexpr uint32_t MT_HW_REV                = 0x70010204;
constexpr uint32_t MT_WFSYS_SW_RST_B        = 0x7c000140;
constexpr int      MT792x_DRV_OWN_RETRY_COUNT = 10;
} // namespace

void MtkWlan::step(const char *state) {
    setProperty("MtkState", state);
    IOLog("MtkWlan: %s\n", state);
}

void MtkWlan::setNum(const char *key, uint64_t val, unsigned bits) {
    setProperty(key, val, bits);
}

// mt792xe_mcu_fw_pmctrl: hand the chip to the firmware (SET_OWN, wait for OWN_SYNC = 1)
int MtkWlan::fwOwn() {
    fwOwnCount++;                               // d47: issue112 candidate 1 counts how often the chip is handed back
    for (int i = 0; i < MT792x_DRV_OWN_RETRY_COUNT; i++) {
        wr(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_SET_OWN);
        if (pollMsec(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_OWN_SYNC, PCIE_LPCR_HOST_OWN_SYNC, 50, 1))
            return i + 1;
    }
    return -1;
}

// __mt792xe_mcu_drv_pmctrl: take the chip back for the driver (CLR_OWN, wait for OWN_SYNC = 0)
int MtkWlan::drvOwn() {
    drvOwnCount++;                              // d47: CLR_OWN, the ownership change candidate 1 blames for the stall
    for (int i = 0; i < MT792x_DRV_OWN_RETRY_COUNT; i++) {
        wr(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_CLR_OWN);
        if (pollMsec(MT_CONN_ON_LPCTL, PCIE_LPCR_HOST_OWN_SYNC, 0, 50, 1))
            return i + 1;
    }
    return -1;
}

// Which interrupt sources IOPCIFamily offers for the card (MSI is what W2 needs)
void MtkWlan::listInterrupts() {
    char buf[96];
    int len = 0;
    buf[0] = 0;
    for (int i = 0; i < 8; i++) {
        int type = 0;
        if (pci->getInterruptType(i, &type) != kIOReturnSuccess)
            break;
        len += snprintf(buf + len, sizeof(buf) - len, "%s%d:%s", i ? " " : "", i,
                        (type & kIOInterruptTypePCIMessaged) ? "msi" :
                        (type & kIOInterruptTypeLevel) ? "level" : "edge");
        if (len >= (int)sizeof(buf))
            break;
    }
    setProperty("MtkInterrupts", buf[0] ? buf : "none");
}

bool MtkWlan::start(IOService *provider) {
    if (!IOService::start(provider))
        return false;
    // 0.7.0 got its work loop from IONetworkController::start (createWorkLoop); the core makes its own
    workLoop = IOWorkLoop::workLoop();
    if (!workLoop) {
        IOService::stop(provider);
        return false;
    }

    remapLock = IOSimpleLockAlloc(); // diagnostics remain unavailable if allocation fails
    pci = OSDynamicCast(IOPCIDevice, provider);
    if (!pci) {
        step("W1 fail: provider is not a PCI device");
        return true; // stay attached so the state is visible
    }
    pci->retain();
    setNum("MtkForcedScanAcceptedId", scanCache.forced);
    // d167: the IO80211Family prints "Card Type: Third-Party Wireless Card" for any PCI vendor outside its
    // Apple/Broadcom table. Present the card as a Broadcom Apple part (0x14E4) so System Information shows a
    // native-style card. The override happens AFTER the kext matched on the real ids, so it cannot break the
    // binding; it only changes what the Wi-Fi family's vendor lookup sees.
    // d329 (user request): keep the real MediaTek ids so the native part is shown instead of a Broadcom one.
    // The "Third-Party Wireless Card" label is produced by SPAirPortReporter's own Apple-vendor gate (d171),
    // which is satisfied by IOVendor below, so the ids can stay truthful.
    {
        OSBoolean *spf = OSDynamicCast(OSBoolean, getProperty("MtkSpoof"));
        const bool spoof = spf && spf->isTrue();
        pci->setProperty("vendor-id", spoof ? 0x14e4 : 0x14c3, 32);
        pci->setProperty("device-id", spoof ? 0x43a0 : 0x7927, 32);
        if (spoof) {
            pci->setProperty("subsystem-vendor-id", 0x106b, 32);
            pci->setProperty("subsystem-id", 0x0134, 32);
        }
        setNum("MtkSpoofOn", spoof ? 1 : 0);
    }
    // d179: SPAirPortReporter searches UP from the IO80211Controller, whose parent is the PCI nub itself
    // (the driver is a sibling branch, so the d171 IOVendor on the driver node was never seen). Publish the
    // Apple identity on the nub the search actually walks.
    pci->setProperty("IOVendor", "Apple");
    pci->setProperty("IOModel", "MT7927");
    // d171: SPAirPortReporter decides "Card Type" by searching the controller chain for IOVendor=="Apple"
    // (agent-16's finding: the reporter's own Apple-vendor gate, not the Family). Publish it on this driver
    // node; with the spoofed 0x14E4/0x0134 ids above the panel should read "AirPort Extreme (0x14E4, 0x0134)".
    setProperty("IOVendor", "Apple");
    setProperty("IOModel", "MT7927");
    // MT7927 (Filogic 380) and its MT6639/0738 ids: same driver family as MT7925 in Linux, but with its own firmware,
    // WFDMA ring indices, interrupt masks, WFSYS reset sequence and ASPM quirk (see MtkFw.cpp)
    {
        uint16_t devId = (uint16_t)(pci->configRead32(kIOPCIConfigVendorID) >> 16);
        isMt7927 = (devId == 0x7927 || devId == 0x6639 || devId == 0x0738);
        setNum("MtkPciDeviceId", devId, 16);
        setProperty("MtkIsMt7927", isMt7927);
        if (isMt7927) disableAspm();
    }
    // IONetworkingFamily takes the interface's IOBuiltin from the controller's provider, which is now this
    // core and no longer the PCI device: carry the device's "built-in" over so en1 stays built-in
    if (OSObject *builtin = pci->getProperty("built-in")) setProperty("built-in", builtin);
    // open networks the connection manager may join by itself (SSID prefixes); none = never
    if (OSArray *list = OSDynamicCast(OSArray, getProperty("MtkAutoOpenSsids"))) {
        for (unsigned i = 0; i < list->getCount() && nAutoOpenSsids < 4; i++) {
            OSString *s = OSDynamicCast(OSString, list->getObject(i));
            if (!s || !s->getLength() || s->getLength() > 32) continue;
            strlcpy(autoOpenSsids[nAutoOpenSsids++], s->getCStringNoCopy(), 33);
        }
    }
    // MtkAutoNetworks: WPA2 networks for a machine without the native menu (installer, other macOS builds); each entry
    // {Ssid, Pmk} with the PMK as 64 hex digits (mtkwifi pmk prints one), never a passphrase
    if (OSArray *list = OSDynamicCast(OSArray, getProperty("MtkAutoNetworks"))) {
        for (unsigned i = 0; i < list->getCount() && nAutoNets < 4; i++) {
            OSDictionary *d = OSDynamicCast(OSDictionary, list->getObject(i));
            OSString *ssid = d ? OSDynamicCast(OSString, d->getObject("Ssid")) : nullptr;
            OSString *pmk = d ? OSDynamicCast(OSString, d->getObject("Pmk")) : nullptr;
            if (!ssid || !pmk || !ssid->getLength() || ssid->getLength() > 32) continue;
            AutoNet &n = autoNets[nAutoNets];
            if (mtk_hex_pmk(pmk->getCStringNoCopy(), n.pmk)) continue;
            n.ssidLen = (uint8_t)ssid->getLength();
            memcpy(n.ssid, ssid->getCStringNoCopy(), n.ssidLen);
            nAutoNets++;
        }
        removeProperty("MtkAutoNetworks");      // the keys do not stay readable in the registry
        setNum("MtkAutoNetworkCount", nAutoNets);
    }
    // Read before W4 programs the firmware. Extra characters must not truncate to a valid alpha2.
    char regionArg[8] = {};
    if (PE_parse_boot_argn("mtkcountry", regionArg, sizeof(regionArg))) {
        if (mtkBootCountry(regionArg, bootCountry)) {
            memcpy(countryWanted, bootCountry, sizeof(bootCountry));
            countryPending = true;
            setProperty("MtkBootCountry", bootCountry);
        } else {
            setProperty("MtkBootCountry", "invalid");
        }
    }
    autoOpen = autoAllowed();
    // link supervisor (I-096): seconds of a dead link before it acts, 0 = off; boot-arg mtkstall= overrides
    uint32_t stallSec = 8;
    if (OSNumber *n = OSDynamicCast(OSNumber, getProperty("MtkStallSec"))) stallSec = n->unsigned32BitValue();
    PE_parse_boot_argn("mtkstall", &stallSec, sizeof(stallSec));
    if (stallSec > 600) stallSec = 600;
    mtk_super_init(&super, stallSec * 1000);
    setNum("MtkStallSec", stallSec);
    // d69 (issue112): mtkstall5g=1 removes the MT7927 5 GHz exclusion, so the supervisor can act on a wedged 5 GHz
    // link instead of leaving it dead until the next boot. Default 0 keeps the d68 behaviour byte for byte.
    int stall5gArg = 0;
    PE_parse_boot_argn("mtkstall5g", &stall5gArg, sizeof(stall5gArg));
    stall5g = (stall5gArg != 0);
    setNum("MtkStall5gOn", stall5g ? 1 : 0);
    // d70 (issue112): mtkscanretry=0 restores the old drop-on-failure behaviour for a same-boot A/B.
    int scanRetryArg = 1;
    PE_parse_boot_argn("mtkscanretry", &scanRetryArg, sizeof(scanRetryArg));
    scanRetryOn = (scanRetryArg != 0);
    setNum("MtkScanRetryOn", scanRetryOn ? 1 : 0);
    if (OSBoolean *value = OSDynamicCast(OSBoolean, getProperty("MtkDhcpBootstrapBasic")))
        dhcpBootstrapBasic = value->isTrue();
    // d87 experiment: mtkstanew=1 sets EXTRA_INFO_NEW on the post-association STA_REC. This build defaults it ON so
    // the experiment needs no config edit; mtkstanew=0 disables it and shipping builds keep the default at 0.
    int staNewArg = 1;
    PE_parse_boot_argn("mtkstanew", &staNewArg, sizeof(staNewArg));
    staNewOn = (staNewArg != 0);
    setNum("MtkStaNewOn", staNewOn ? 1 : 0);
    // d85 experiment: mtkresta=1 re-applies STA_REC(ASSOC) once ~2 s after the link comes up. This build defaults it
    // ON so the experiment needs no config edit; mtkresta=0 disables it, and shipping builds keep the default at 0.
    int staReapplyArg = 1;
    PE_parse_boot_argn("mtkresta", &staReapplyArg, sizeof(staReapplyArg));
    staReapplyOn = (staReapplyArg != 0);
    setNum("MtkStaReapplyOn", staReapplyOn ? 1 : 0);
    // d83/d84: mtkmsgack feeds the tag0 MSG sampled-status record into isolated counters only.
    // d83 shipped it default-OFF; THIS build (d84) is the labelled experiment with the default ON so the
    // feed can be exercised without editing the user's config.plist. Still isolated: no txsLast, no BA,
    // no rate control, no handshake. mtkmsgack=0 still turns it off explicitly.
    int msgAckArg = 1;
    PE_parse_boot_argn("mtkmsgack", &msgAckArg, sizeof(msgAckArg));
    msgAckEnabled = (msgAckArg != 0);
    setNum("MtkMsgAckOn", msgAckEnabled ? 1 : 0);
    // d73 (802.11ax): mtkheab=1 re-enables the old alternate HE/control-arm behaviour; default is HE on every
    // eligible association.
    int heAbArg = 0;
    PE_parse_boot_argn("mtkheab", &heAbArg, sizeof(heAbArg));
    heAbOn = (heAbArg != 0);
    setNum("MtkHeAbOn", heAbOn ? 1 : 0);
    // d74 (issue112): mtkrxwatch = milliseconds to observe stalled MAIN RX under outbound traffic,
    // 0 disables it; mtkrxwatchcap = reload budget for the boot (default 3).
    // d75: default OFF and log-only. Two additional boots were observed during the d74 experiment.
    // Shutdown cause 5/unclean-unmount logs do not establish a reload-induced hard reset; keep the risky path off: 
    //   mtkrxwatch=3000        enable detection (freeze ms; 0 = off, the default)
    //   mtkrxwatchreload=1     allow reload(); without it a detection is only counted (MtkRxWatch)
    uint32_t rxWatchMs = 0, rxWatchCap = 3, rxWatchReload = 0;
    int fcsFilter = 1;
    PE_parse_boot_argn("mtkfcsfilter", &fcsFilter, sizeof(fcsFilter));
    fcsFilterEnabled = fcsFilter != 0;           // opt out when collecting host-side bad-FCS descriptors
    PE_parse_boot_argn("mtkrxwatch", &rxWatchMs, sizeof(rxWatchMs));
    PE_parse_boot_argn("mtkrxwatchcap", &rxWatchCap, sizeof(rxWatchCap));
    PE_parse_boot_argn("mtkrxwatchreload", &rxWatchReload, sizeof(rxWatchReload));
    if (rxWatchMs > 60000) rxWatchMs = 60000;
    if (rxWatchCap > 20) rxWatchCap = 20;
    rxWatchOn = rxWatchMs != 0;
    mtk_rxwatch_init(&rxWatch, rxWatchMs, rxWatchCap, 60000, rxWatchReload != 0);
    setNum("MtkRxWatchMs", rxWatchMs);
    setNum("MtkRxWatchCap", rxWatchCap);
    setNum("MtkRxWatchReloadOn", rxWatchReload != 0 ? 1 : 0);
    // Enabled in this field-test build. The existing watcher must still permit reloading.
    uint32_t rxRescanArg = 1;
    PE_parse_boot_argn("mtkrxrescan", &rxRescanArg, sizeof(rxRescanArg));
    rxRescanOn = rxRescanArg != 0;
    setNum("MtkRxRescanOn", rxRescanOn ? 1 : 0);
    // d46 (issue112): mtknoawakerx=1 stops advertising WAKE_RX_PCIE in MT_MCU2HOST_SW_INT_ENA. The firmware is told
    // not to park RX for that handshake, so a boot with the flag and a boot without it differ in that one bit.
    int noWakeRx = 0;
    PE_parse_boot_argn("mtknoawakerx", &noWakeRx, sizeof(noWakeRx));
    fNoWakeRx = (noWakeRx != 0);
    // 0.13.2d28: the null-data PM handshake around an AWDL ROC window (PM=1 before the window, PM=0 when it ends).
    // boot-arg mtkawdlpm=0 turns it off, which is plain ROC and the d26 behaviour, for an A/B on the same machine.
    uint32_t awdlPm = 1;
    if (PE_parse_boot_argn("mtkawdlpm", &awdlPm, sizeof(awdlPm))) awdlPmOn = awdlPm != 0;
    setNum("MtkAwdlPm", awdlPmOn ? 1 : 0);
    // 0.13.2d29: one-shot self-test that sends only the two Null data frames and never touches ROC. Published here so
    // "was it even asked for" is visible in ioreg before any association exists.
    uint32_t awdlPmTest = 0;
    if (PE_parse_boot_argn("mtkawdlpmtest", &awdlPmTest, sizeof(awdlPmTest))) awdlPmTestOn = awdlPmTest == 1;
    setProperty("MtkAwdlPmTest", awdlPmTestOn ? "armed" : "not-requested");
    // 0.13.2d31 (BUG1/BUG3): the ROC experiment switchboard, all default-off so nothing changes unless asked for.
    // mtkrocforceabort=1  abort before every acquire, even when rocHeld is false (isolates a stale firmware ROC)
    // mtkrocautodd=1      join ROC asks dbdcband 0xff (Linux's value) instead of the spelled-out band
    // mtkrocjoinms=<ms>   the 5 GHz join ROC dwell (100..600000; default 600000, the 0.13.2 value)
    uint32_t rocForce = 0;
    if (PE_parse_boot_argn("mtkrocforceabort", &rocForce, sizeof(rocForce))) rocForceAbort = rocForce != 0;
    uint32_t rocAuto = 0;
    if (PE_parse_boot_argn("mtkrocautodd", &rocAuto, sizeof(rocAuto))) rocAutoDd = rocAuto != 0;
    uint32_t rocMs = 0;
    if (PE_parse_boot_argn("mtkrocjoinms", &rocMs, sizeof(rocMs))) {
        if (rocMs < 100) rocMs = 100;
        if (rocMs > 600000) rocMs = 600000;
        rocJoinMs = rocMs;
    }
    setNum("MtkRocForceAbort", rocForceAbort ? 1 : 0);
    setNum("MtkRocAutoDd", rocAutoDd ? 1 : 0);
    setNum("MtkRocJoinMs", rocJoinMs);
    // 0.13.2d31 (BUG2): mtkrx7=0 is the "no ring 7 at all" control - no buffers, no prefetch slot, no WM2 IRQ bit -
    // i.e. option B of the two ways to remove the "prefetch + IRQ for a ring the driver never allocated" mismatch.
    // d100: mtksmpstep changes the 1-in-N TX-status sampling period so a 64-frame alias can be broken.
    uint32_t smpStep = 64;   // shipping default; the d101 calibration used 65 and reverted after the test
    (void)PE_parse_boot_argn("mtksmpstep", &smpStep, sizeof(smpStep));
    if (smpStep < 1) smpStep = 1;
    if (smpStep > 4096) smpStep = 4096;
    // d320: plist override (OpenCore rewrites nvram boot-args, so a boot-arg cannot select this)
    if (OSNumber *ss = OSDynamicCast(OSNumber, getProperty("MtkSmpStep"))) {
        uint32_t v = ss->unsigned32BitValue();
        if (v >= 1 && v <= 4096) smpStep = v;
    }
    txsSampleStep = smpStep;
    setNum("MtkSmpStep", txsSampleStep);
    // d92 (E0): mtkallstatus=1 requests TX status on every unicast data frame. The E0 experiment ran with the
    // default ON; d94 keeps the switch but restores the shipping default (every 64th frame).
    uint32_t allStatusArg = 0;
    (void)PE_parse_boot_argn("mtkallstatus", &allStatusArg, sizeof(allStatusArg));
    allStatusOn = allStatusArg != 0;
    if (OSBoolean *asb = OSDynamicCast(OSBoolean, getProperty("MtkAllStatus"))) allStatusOn = asb->isTrue();
    setNum("MtkTxD6Override", txd6Override);   // d127: live probe via kMtkUcProbe/MTK_TUNE_TXD6 only (no boot-arg)
    setNum("MtkAllStatusOn", allStatusOn ? 1 : 0);
    // d89/d90: mtkirqdisjoint=0 restores the pre-d77 interrupt union (ring 7's bit can be enabled through the TX
    // half even with mtkrx7=0). d89 shipped default 1 (the d77 behaviour). THIS build is the labelled A/B arm: the
    // default is 0 so the pre-d77 behaviour runs without editing the user's config. mtkirqdisjoint=1 still wins.
    uint32_t irqDisjointArg = 1;   // d93: back to the d78 behaviour; only E0 (allStatus) is the variable here
    (void)PE_parse_boot_argn("mtkirqdisjoint", &irqDisjointArg, sizeof(irqDisjointArg));
    // d91: assign unconditionally. The member default is `true` for safety, so an absent boot-arg must still
    // be able to select the A/B arm through this local default; with the previous `if (parse)` form the local
    // default was dead code and the experiment silently ran the d77 behaviour.
    irqDisjointOn = irqDisjointArg != 0;
    setNum("MtkIrqDisjointOn", irqDisjointOn ? 1 : 0);
    uint32_t rx5 = 1;
    if (PE_parse_boot_argn("mtkrx5", &rx5, sizeof(rx5))) rxData1On = rx5 != 0;
    uint32_t rx7 = 1;
    if (PE_parse_boot_argn("mtkrx7", &rx7, sizeof(rx7))) rxTxDoneOn = rx7 != 0;
    setNum("MtkRx7On", rxTxDoneOn ? 1 : 0);
    // 0.10.0: which front end owns the data path. MtkFrontEnd "native" waits for MtkWlanNative.kext (falls back to the
    // Ethernet front end if it declines or stays away); boot-arg mtkfe=native|ethernet overrides the plist
    if (OSString *feStr = OSDynamicCast(OSString, getProperty("MtkFrontEnd"))) feNativeWanted = feStr->isEqualTo("native");
    char feArg[16] = {};
    if (PE_parse_boot_arg_str("mtkfe", feArg, sizeof(feArg))) feNativeWanted = !strcmp(feArg, "native");
    OSNumber *rate = OSDynamicCast(OSNumber, getProperty("MtkDataRate"));
    if (rate && rate->unsigned32BitValue() >= 18 && rate->unsigned32BitValue() <= 25) dataRate = (uint8_t)rate->unsigned8BitValue();
    OSBoolean *pwr = OSDynamicCast(OSBoolean, getProperty("MtkPower"));
    if (pwr) powerOn = pwr->isTrue();
    OSBoolean *rxba = OSDynamicCast(OSBoolean, getProperty("MtkRxBa"));
    if (rxba) rxBaOn = rxba->isTrue();
    OSBoolean *txba = OSDynamicCast(OSBoolean, getProperty("MtkTxBa"));
    if (txba) txBaOn = txba->isTrue();
    OSBoolean *ht = OSDynamicCast(OSBoolean, getProperty("MtkHt"));
    if (ht) htOn = ht->isTrue();
    OSBoolean *ams = OSDynamicCast(OSBoolean, getProperty("MtkAmsdu"));
    if (ams) amsduOn = ams->isTrue();
    setNum("MtkAmsdu", amsduOn ? 1 : 0);
    // d218: host-assigned data sequence numbers. The BA window is only trustworthy when the driver owns the
    // sequence space it negotiates (the card-assigned counter cannot be read back), so this is a plist switch.
    OSBoolean *txseq = OSDynamicCast(OSBoolean, getProperty("MtkTxSeq"));
    if (txseq) txSeqOwn = txseq->isTrue();
    setNum("MtkTxSeqOwn", txSeqOwn ? 1 : 0);
    // d220: the card takes the sequence from the frame header for normal frames (the reference driver only
    // sets TXD3 SN_VALID for injected ones). Host sequencing therefore means: write the header, leave TXD3
    // alone. The SN_VALID form stays available for the A/B that showed it breaks unicast.
    OSBoolean *snvalid = OSDynamicCast(OSBoolean, getProperty("MtkTxSeqSnValid"));
    if (snvalid) txSeqSnValid = snvalid->isTrue();
    setNum("MtkTxSeqSnValid", txSeqSnValid ? 1 : 0);
    // d219: program the originator record immediately after the request only when explicitly asked; the
    // d218 run showed that doing it optimistically can leave the AP without a matching session, which
    // stops the uplink completely. Keep it behind its own switch so the sequence change alone can be A/B'd.
    // d225: keep the join park at 20 MHz, then widen it once the link is up. Asking for the wide park
    // before the association made the join fail (d213/d215); the link is only ever re-described here.
    OSBoolean *bao = OSDynamicCast(OSBoolean, getProperty("MtkBaaAmpdu"));
    if (bao) baAmpduOn = bao->isTrue();
    {
        OSNumber *tp = OSDynamicCast(OSNumber, getProperty("MtkTxdPwr"));
        if (tp) txdPwr = (uint8_t)tp->unsigned32BitValue();
        setNum("MtkTxdPwr", txdPwr);
    }
    {
        int pseoff = 0;
        if (PE_parse_boot_argn("mtkpseoff", &pseoff, sizeof(pseoff)) && pseoff) pseOn = false;
    }
    OSBoolean *sku = OSDynamicCast(OSBoolean, getProperty("MtkSku"));
    if (sku) skuOn = sku->isTrue();
    setNum("MtkSkuOn", skuOn ? 1 : 0);
    OSBoolean *sbo = OSDynamicCast(OSBoolean, getProperty("MtkStaBaOffload"));
    if (sbo) staBaOffloadOn = sbo->isTrue();
    // d286: MtkDbdcEnable was referenced by hwInit but never read from the plist/boot-arg, so the knob was dead
    // and DBDC was always on. Wire it here (plus mtknodbdc=1 as the boot-arg form).
    {
        {
        OSNumber *dq = OSDynamicCast(OSNumber, getProperty("MtkDataQ"));
        if (dq) dataQ = (uint8_t)dq->unsigned32BitValue();
        setNum("MtkDataQ", dataQ);
    }
    OSBoolean *dbe = OSDynamicCast(OSBoolean, getProperty("MtkDbdcEnable"));
        int nodb = 0;
        if (dbe) noDbdc = !dbe->isTrue();
        if (PE_parse_boot_argn("mtknodbdc", &nodb, sizeof(nodb)) && nodb) noDbdc = true;
    }
    setNum("MtkNoDbdc", noDbdc ? 1 : 0);
    // Default-off, startup-only TXD5 experiment; never changes the channel or reloads firmware.
    if (OSBoolean *ts = OSDynamicCast(OSBoolean, getProperty("MtkTxStatusSampleOnly"))) txStatusSampleOnly = ts->isTrue();
    setNum("MtkTxStatusSampleOnlyOn", txStatusSampleOnly ? 1 : 0);
    {
        int dby = 0;
        if (PE_parse_boot_argn("mtkdmasbypass", &dby, sizeof(dby)) && dby) dmasBypass = true;
        int noOm = 0;
        if (PE_parse_boot_argn("mtknoomap", &noOm, sizeof(noOm)) && noOm) txd2OwnMacMap = false;
        int hl = 0;
        if (PE_parse_boot_argn("mtkhladder", &hl, sizeof(hl)) && hl) heLadderAuto = true;
        OSBoolean *hlb = OSDynamicCast(OSBoolean, getProperty("MtkHeLadder"));
        if (hlb) heLadderAuto = hlb->isTrue();
        setNum("MtkHeLadderOn", heLadderAuto ? 1 : 0);
        int np = 0;
        if (PE_parse_boot_argn("mtknoprotect", &np, sizeof(np)) && np) txNoProtect = true;
    }
    {
        OSBoolean *npb = OSDynamicCast(OSBoolean, getProperty("MtkNoProtect"));
        if (npb) txNoProtect = npb->isTrue();
        int nwp = 0;
        if (PE_parse_boot_argn("mtknowinparity", &nwp, sizeof(nwp)) && nwp) winParityFix = false;
    }
    OSBoolean *dsh = OSDynamicCast(OSBoolean, getProperty("MtkDmashel"));
    if (dsh) dmashelOn = dsh->isTrue();
    setNum("MtkDmashel", dmashelOn ? 1 : 0);
    OSBoolean *a20 = OSDynamicCast(OSBoolean, getProperty("MtkAssoc20Only"));
    if (a20) assoc20Only = a20->isTrue();
    setNum("MtkAssoc20Only", assoc20Only ? 1 : 0);
    {
        OSNumber *pr = OSDynamicCast(OSNumber, getProperty("MtkParkRelMs"));
        if (pr) parkRelDelayMs = pr->unsigned32BitValue();
        setNum("MtkParkRelMs", parkRelDelayMs);
    }
    OSBoolean *pl = OSDynamicCast(OSBoolean, getProperty("MtkNoPark"));
    if (pl) parklessOn = pl->isTrue();
    setNum("MtkNoPark", parklessOn ? 1 : 0);
    if (OSNumber *jr = OSDynamicCast(OSNumber, getProperty("MtkJoinReloadAfter"))) joinReloadAfter = jr->unsigned32BitValue();
    setNum("MtkJoinReloadAfter", joinReloadAfter);
    OSBoolean *no = OSDynamicCast(OSBoolean, getProperty("MtkHeNoOmi"));
    if (no) heNoOmi = no->isTrue();
    setNum("MtkHeNoOmi", heNoOmi ? 1 : 0);
    OSBoolean *ru = OSDynamicCast(OSBoolean, getProperty("MtkHeRuMap"));
    if (ru) heRuMap = ru->isTrue();
    setNum("MtkHeRuMap", heRuMap ? 1 : 0);
    OSBoolean *cs = OSDynamicCast(OSBoolean, getProperty("MtkChanSwitch"));
    if (cs) chanSwitchOn = cs->isTrue();
    setNum("MtkChanSwitchOn", chanSwitchOn ? 1 : 0);
    OSBoolean *adv = OSDynamicCast(OSBoolean, getProperty("MtkHeAdv160"));
    if (adv) heAdv160 = adv->isTrue();
    setNum("MtkHeAdv160", heAdv160 ? 1 : 0);
    OSBoolean *cp = OSDynamicCast(OSBoolean, getProperty("MtkCapiPwr"));
    if (cp) capiPwrOn = cp->isTrue();
    setNum("MtkCapiPwr", capiPwrOn ? 1 : 0);
    OSBoolean *pjw = OSDynamicCast(OSBoolean, getProperty("MtkParkJoinWide"));
    if (pjw) parkJoinWide = pjw->isTrue();
    setNum("MtkParkJoinWide", parkJoinWide ? 1 : 0);
    OSNumber *dom5gv = OSDynamicCast(OSNumber, getProperty("MtkDom5g"));
    if (dom5gv) dom5gBw = dom5gv->unsigned32BitValue();
    OSNumber *dom6gv = OSDynamicCast(OSNumber, getProperty("MtkDom6g"));
    if (dom6gv) dom6gBw = dom6gv->unsigned32BitValue();
    setNum("MtkDom5g", dom5gBw);
    setNum("MtkDom6g", dom6gBw);
    OSBoolean *rlmLinuxv = OSDynamicCast(OSBoolean, getProperty("MtkRlmLinux"));
    if (OSBoolean *pw = OSDynamicCast(OSBoolean, getProperty("MtkPreRlmWide"))) preRlmWide = pw->isTrue();
    setNum("MtkPreRlmWide", preRlmWide ? 1 : 0);
    if (rlmLinuxv) rlmLinux = rlmLinuxv->isTrue();
    setNum("MtkRlmLinux", rlmLinux ? 1 : 0);
    OSBoolean *rlm6639v = OSDynamicCast(OSBoolean, getProperty("MtkRlm6639"));
    if (rlm6639v) rlm6639 = rlm6639v->isTrue();
    setNum("MtkRlm6639", rlm6639 ? 1 : 0);
    if (OSBoolean *ip = OSDynamicCast(OSBoolean, getProperty("MtkIpHome80")))
        ipHomeEnabled = ip->isTrue();
    OSBoolean *park80 = OSDynamicCast(OSBoolean, getProperty("MtkPark80"));
    if (park80) rocParkWide = park80->isTrue();
    setNum("MtkPark80", rocParkWide ? 1 : 0);
    if (OSBoolean *rw = OSDynamicCast(OSBoolean, getProperty("MtkHomeRenewWide")))
        homeRenewWide = rw->isTrue();
    setNum("MtkHomeRenewWideOn", homeRenewWide ? 1 : 0);
    OSBoolean *badirect = OSDynamicCast(OSBoolean, getProperty("MtkBaDirect"));
    if (badirect) txBaDirect = badirect->isTrue();
    OSNumber *mbw = OSDynamicCast(OSNumber, getProperty("MtkMaxBw"));
    if (mbw && mbw->unsigned32BitValue() <= 3) maxBw = (uint8_t)mbw->unsigned32BitValue();
    // 802.11ax is opt-in and default off: without mtkhe=1 the BSS and STA records below never carry an AX phymode
    // bit, never carry STA_REC_HE_V2 and never carry UNI_BSS_INFO_HE_BASIC, so the link is described exactly as
    // 0.13.2d48 describes it. The switch exists so an A/B on the same machine needs no rebuild.
    uint32_t heArg = 0;
    if (PE_parse_boot_argn("mtkhe", &heArg, sizeof(heArg))) heOn = heArg != 0;
    setNum("MtkHeOn", heOn ? 1 : 0);
    // 160 MHz is a separate switch from HE on purpose: if both moved together and the link broke we could not
    // tell which of the two the AP or the firmware objected to.
    uint32_t he160Arg = 0;
    if (PE_parse_boot_argn("mtkhe160", &he160Arg, sizeof(he160Arg))) he160On = he160Arg != 0;
    setNum("MtkHe160On", he160On ? 1 : 0);
    if (OSBoolean *six = OSDynamicCast(OSBoolean, getProperty("MtkSixHe160")))
        sixHe160On = six->isTrue();
    setNum("MtkSixMaxBw", mtkSixWidthLimit(assoc20Only, maxBw, he160On, sixHe160On));
    setProperty("MtkMilestone", "W1");

    setNum("MtkPciCommandBefore", pci->configRead16(kIOPCIConfigCommand), 16);
    pci->setMemoryEnable(true);
    pci->setBusMasterEnable(true);
    setNum("MtkPciCommand", pci->configRead16(kIOPCIConfigCommand), 16);

    map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0);
    if (!map) {
        step("W1 fail: BAR0 map");
        return true;
    }
    mmio = (volatile uint8_t *)map->getVirtualAddress();
    mmioLen = (uint32_t)map->getLength();
    setNum("MtkBar0Phys", map->getPhysicalAddress(), 64);
    setNum("MtkBar0Size", mmioLen);
    step("W1 BAR0 mapped");

    listInterrupts();

    mapper = IOMapper::copyMapperForDevice(pci);
    setProperty("MtkMapper", mapper ? "device mapper" : "none (physical addresses)");
    // Join the power plane before any chip access, and keep the function out of D3hot: a config/BAR read of a powered
    // down function can hold the PCIe link and stall the boot processor (white apple before the login window).
    static IOPMPowerState powerStates[2] = {
        {kIOPMPowerStateVersion1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
        {kIOPMPowerStateVersion1, kIOPMPowerOn, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0},
    };
    PMinit();
    provider->joinPMtree(this);
    pmJoined = registerPowerDriver(this, powerStates, 2) == kIOReturnSuccess;
    setProperty("MtkPmJoined", pmJoined);
    pci->enablePCIPowerManagement(kPCIPMCSPowerStateD0);   // disable PCI PM: the function stays in D0

    uint32_t mtkoff = 0;
    if (PE_parse_boot_argn("mtkoff", &mtkoff, sizeof(mtkoff)) && mtkoff) {
        step("W0 skip: mtkoff is set");
        registerService();
        return true;
    }
    // W1..W3 off the boot path: a wedged chip must not hold the boot
    const bool deferred = isMt7927 && feNativeWanted && deferNativePublication();
    retain();
    if (!IOCreateThread(&MtkWlan::bringUpThread, this)) {
        if (deferred) publishNativeProvider("worker-unavailable");
        release();
    }
    if (!deferred) registerService();
    return true;
}

// Matching a Native child starts WCL, which can cache its first platform reply.
bool MtkWlan::deferNativePublication() {
    nativePublicationTimer = IOTimerEventSource::timerEventSource(this, &MtkWlan::nativePublicationExpired);
    if (!nativePublicationTimer) return false;
    if (workLoop->addEventSource(nativePublicationTimer) != kIOReturnSuccess) {
        OSSafeReleaseNULL(nativePublicationTimer);
        return false;
    }
    __atomic_store_n(&nativePublicationPending, true, __ATOMIC_RELEASE);
    // Firmware initialization runs on its own kernel thread. The work loop can still
    // publish a conservative provider if hardware bring-up does not finish.
    if (nativePublicationTimer->setTimeoutMS(15000) == kIOReturnSuccess) return true;
    __atomic_store_n(&nativePublicationPending, false, __ATOMIC_RELEASE);
    workLoop->removeEventSource(nativePublicationTimer);
    OSSafeReleaseNULL(nativePublicationTimer);
    return false;
}

void MtkWlan::publishNativeProvider(const char *reason) {
    if (!__atomic_exchange_n(&nativePublicationPending, false, __ATOMIC_ACQ_REL) || isInactive()) return;
    setProperty("MtkNativePublication", reason);
    registerService(kIOServiceAsynchronous);
}

void MtkWlan::nativePublicationExpired(OSObject *owner, IOTimerEventSource *) {
    static_cast<MtkWlan *>(owner)->publishNativeProvider("startup-timeout");
}

void MtkWlan::bringUpThread(void *arg) {
    MtkWlan *self = (MtkWlan *)arg;
    IOSleep(1500);                 // let the desktop come up; the boot path never waits for the chip again
    if (!self->isInactive()) self->bringUpThreadBody();
    self->publishNativeProvider("startup-incomplete");
    self->release();
}

void MtkWlan::bringUpThreadBody() {
    setNum("MtkLpctlBefore", rr(MT_CONN_ON_LPCTL));
    int fw = fwOwn();
    setNum("MtkFwOwnTries", (uint32_t)fw);
    int drv = drvOwn();
    setNum("MtkDrvOwnTries", (uint32_t)drv);
    if (drv < 0 && pciFlr()) {                  // I-081: a chip left wedged by a warm restart
        fw = fwOwn();
        drv = drvOwn();
        setNum("MtkDrvOwnTriesAfterFlr", (uint32_t)drv);
    }
    setNum("MtkLpctl", rr(MT_CONN_ON_LPCTL));
    if (drv < 0) {
        setNum("MtkBadAccess", badAccess);
        step(fw < 0 ? "W1 fail: fw_own and drv_own" : "W1 fail: drv_own");
        return;
    }

    uint32_t chipId = rr(MT_HW_CHIPID);
    uint32_t hwRev = rr(MT_HW_REV);
    setNum("MtkChipId", chipId);
    setNum("MtkHwRev", hwRev);
    setNum("MtkAsicRevision", (chipId << 16) | (hwRev & 0xff)); // mdev->rev in mt7925_pci_probe
    setNum("MtkConnOnMisc", rr(MT_CONN_ON_MISC));
    setNum("MtkWfsysSwRst", rr(MT_WFSYS_SW_RST_B));
    setNum("MtkBadAccess", badAccess);

    if (isMt7927 && (chipId & 0xffff) != 0x7927) {
        // mt7925_pci_probe: the MT7927/6639/0738 report their raw id, force chip=0x7927
        setNum("MtkRawChipId", chipId);
        chipId = (chipId & 0xffff0000u) | 0x7927u;
        setNum("MtkChipId", chipId);
    }
    uint32_t wantChip = isMt7927 ? 0x7927u : 0x7925u;
    if ((chipId & 0xffff) != wantChip) {
        step(isMt7927 ? "W1 partial: drv_own ok, unexpected MT7927 chip id" : "W1 partial: drv_own ok, unexpected chip id");
        return;
    }
    step(isMt7927 ? "W1 pass: drv_own ok, chip 7927" : "W1 pass: drv_own ok, chip 7925");

    bringUp();
    setNum("MtkBadAccess", badAccess);
    setProperty("MtkBringUpDone", true);
    IOLog("MtkWlan: bring-up thread finished\n");
}

// Sleep is off on this machine; system sleep and wake only need an acknowledgement
IOReturn MtkWlan::setPowerState(unsigned long state, IOService *device) {
    return kIOPMAckImplied;
}

// On the gate, so no tick or front-end call touches the chip while it is being reset
void MtkWlan::systemWillShutdown(IOOptionBits specifier) {
    if (specifier == kIOMessageSystemWillPowerOff || specifier == kIOMessageSystemWillRestart) {
        const char *why = specifier == kIOMessageSystemWillRestart ? "restart" : "power off";
        if (workLoop)
            workLoop->runAction([](OSObject *o, void *w, void *, void *, void *) -> IOReturn {
                static_cast<MtkWlan *>(o)->quiesce((const char *)w);
                return kIOReturnSuccess;
            }, this, (void *)why);
        else
            quiesce(why);
    }
    IOService::systemWillShutdown(specifier);
}

void MtkWlan::stop(IOService *provider) {
    if (workLoop)
        workLoop->runAction([](OSObject *o, void *, void *, void *, void *) -> IOReturn {
            static_cast<MtkWlan *>(o)->stopCsiCapture();
            static_cast<MtkWlan *>(o)->stopSramWindow();
            return kIOReturnSuccess;
        }, this);
    stopFwLogHeader(); // drain any in-progress BAR snapshot before releasing the PCI mapping
    __atomic_store_n(&nativePublicationPending, false, __ATOMIC_RELEASE);
    if (nativePublicationTimer) {
        nativePublicationTimer->cancelTimeout();
        workLoop->removeEventSource(nativePublicationTimer);
        OSSafeReleaseNULL(nativePublicationTimer);
    }
    if (pmJoined) {
        PMstop();
        pmJoined = false;
    }
    if (timer) {
        timer->cancelTimeout();
        if (workLoop) workLoop->removeEventSource(timer);
        OSSafeReleaseNULL(timer);
    }
    // LANE A: freeze the attempt (if any) while the counters still exist; secReset() is the last read of them.
    att.endSecReset(ticks, joinState, 0xffffffffu, attCounts());
    secReset();
    resetSae();
    mtk_zero(&saeCredentials, sizeof(saeCredentials));
    mtk_zero(wantPmk, sizeof(wantPmk));
    mtk_zero(autoNets, sizeof(autoNets));
    // the front end (child) is stopped before its provider; its stop already removed the callbacks
    if (irqIndex >= 0) {
        pci->disableInterrupt(irqIndex);
        pci->unregisterInterrupt(irqIndex);
        irqIndex = -1;
    }
    if (mmio)
        rawWrite(0xd4208, rawRead(0xd4208) & ~0x5u); // WFDMA0 GLO_CFG: stop TX/RX DMA before freeing rings
    for (uint8_t t = 0; t < 8; t++) rxBaStop(t);
    ringFree(txData); ringFree(txMcu); ringFree(txFwdl); ringFree(rxMcu); ringFree(rxData); ringFree(rxData1); ringFree(rxTxDone);
    OSSafeReleaseNULL(mapper);
    OSSafeReleaseNULL(map);
    mmio = nullptr;
    OSSafeReleaseNULL(pci);
    IOService::stop(provider);
}

void MtkWlan::free() {
    if (feFallbackCall) {
        thread_call_cancel(feFallbackCall);
        thread_call_free(feFallbackCall);
        feFallbackCall = nullptr;
    }
    OSSafeReleaseNULL(frontEnd);
    OSSafeReleaseNULL(workLoop);
    if (remapLock) { IOSimpleLockFree(remapLock); remapLock = nullptr; }
    IOService::free();
}

void MtkWlan::disableAspm() {
    // mt76_pci_disable_aspm(): the MT7927 has an ASPM L1 / WFDMA erratum (mt7925_pci_probe), clear ASPM control
    UInt8 cap = 0;
    if (!pci->findPCICapability(kIOPCIPCIExpressCapability, &cap)) {
        setProperty("MtkAspmDisabled", false);
        return;
    }
    UInt16 lctl = pci->configRead16(cap + 0x10);
    setNum("MtkLinkControlBefore", lctl, 16);
    pci->configWrite16(cap + 0x10, (UInt16)(lctl & ~0x3u));   // ASPM Control = disabled
    setNum("MtkLinkControl", pci->configRead16(cap + 0x10), 16);
    setProperty("MtkAspmDisabled", true);
}
