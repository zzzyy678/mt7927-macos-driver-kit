// <wtl> project: mtkwlannative | file: src/MtkWlanNative.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// The Wi-Fi front end matches an ABI-checked MtkWlanNativeProvider. The
// controller and that provider share one Wi-Fi queue from first attach
// through teardown. The MtkWlan core retains its separate hardware loop.
#pragma once
#include "IO80211Controller.h"
#include "MtkRf3Evidence.hpp"
#include "IO80211WorkQueue.h"
#include "corecapture_min.h"
#include "MtkCoreApi.h"
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOCommandGate.h>

class MtkWlanNativeIf;
class MtkAwdlInterface;   // AWDL (AirDrop) role-6 virtual interface

class MtkWlanNative : public IO80211Controller {
    OSDeclareDefaultStructors(MtkWlanNative)

public:
    bool attach(IOService *provider) override;
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    IOReturn selectMedium(const IONetworkMedium *medium) override;
    IOReturn getHardwareAddress(IOEthernetAddress *address) override;
    IOWorkLoop *getWorkLoop() const override;
    IOReturn newUserClient(task_t task, void *securityID, UInt32 type, OSDictionary *properties, IOUserClient **handler) override;
    using IO80211Controller::newUserClient;

    // IO80211Controller virtuals a subclass must provide (pure in abi/<build>/IO80211Controller.h)
    bool createWorkQueue() override;
    IO80211WorkQueue *getWorkQueue() const override;
    CCLogStream *getLogger() const override;
    IO80211FaultReporter *getFaultReporterFromDriver() override;
    int isCommandProhibited(int cmd) override;
    // AWDL-probe (2026-11-07): observe whether the Family ever asks this controller to
    // AWDL bring-up: called from the thread callback, so public.
    void scheduleAwdlCreate();
    // Publish a virtual interface into the Family's network stack (the step the
    // infra interface gets during its own start). Without it the Family keeps the
    // "Unknown" default and no BSD interface is created.
    bool attachVirtualIface(OSObject *vif) { return this->attachInterface(vif, this); }
    void createAwdlInterface();
    // The real awdl0 entry point: IO80211InfraProtocol slot 558 (APPLE80211_IOC_VIRTUAL_IF_CREATE).
    // Creates the role-6 interface through attachVirtualInterface (which reaches the
    // createVirtualInterface override), starts it so registerEthernetInterface publishes
    // awdl0, and writes the address and BSD name back into the caller's request.
    IOReturn familyVirtualIfCreate(struct apple80211_virt_if_create_data *d);
    // create/enable virtual (awdl) interfaces. createVirtualInterface is the
    // Family's vif factory (slot 445): it hands back the new interface object.
    IOReturn enableVirtualInterface(IO80211VirtualInterface *v) override;
    IOReturn disableVirtualInterface(IO80211VirtualInterface *v) override;
    IO80211VirtualInterface *createVirtualInterface(ether_addr *mac, uint32_t type) override;
    IOReturn attachVirtualInterface(IO80211VirtualInterface **v, ether_addr *mac, uint32_t type, bool attach) override;
    IOReturn detachVirtualInterface(IO80211VirtualInterface *v, bool detach) override;
    IOReturn handleCardSpecific(IO80211SkywalkInterface *i, unsigned long cmd, void *data, bool set) override;
    IOReturn getDRIVER_VERSION(IO80211SkywalkInterface *i, apple80211_version_data *d) override;
    IOReturn getHARDWARE_VERSION(IO80211SkywalkInterface *i, apple80211_version_data *d) override;
    IOReturn getPLATFORM_CONFIG(IO80211SkywalkInterface *interface, apple80211_platform_config *data) override;
    IOReturn getCARD_CAPABILITIES(IO80211SkywalkInterface *i, apple80211_capability_data *d) override;
    IOReturn getPOWER(IO80211SkywalkInterface *i, apple80211_power_data *d) override;
    IOReturn setPOWER(IO80211SkywalkInterface *i, apple80211_power_data *d) override;
    IOReturn getCOUNTRY_CODE(IO80211SkywalkInterface *i, apple80211_country_code_data *d) override;
    IOReturn setCOUNTRY_CODE(IO80211SkywalkInterface *i, apple80211_country_code_data *d) override;
    void noteApCountry(const uint8_t cc[2]);
    IOReturn setGET_DEBUG_INFO(IO80211SkywalkInterface *i, apple80211_debug_command *d) override;

    // for the interface
    const mtk_core_ops_v3 *coreOps() const { return ops; }
    const mtk_core_ops_v4 *coreOps4() const { return ops4; }   // null on a v3 core (0.10.0): no set_mac
    const mtk_core_ops_v5 *coreOps5() const { return ops5; }   // null before core 0.12.1: no rate details, no country
    const mtk_core_ops_v6 *coreOps6() const { return ops6; }   // null before the v6 core: no AWDL radio window
    const mtk_subset_scan_ops *subsetScanOps() const { return subsetScan; }
    mtk_rnr_source_fn rnrSourceOps() const { return rnrSource; }
    const mtk_partial_scan_ops *restrictedScanOps() const { return restrictedScan; }
    const mtk_partial_scan_ops *passiveScanOps() const { return passiveScan; }
    const mtk_partial_scan_ops *partialScanOps() const { return partialScan; }
    mtk_queued_active_scan_fn queuedActiveScanOps() const { return queuedActiveScan; }
    mtk_six_home_scan_fn sixHomeScanOps() const { return sixHomeScan; }
    const mtk_named_scan_ops *namedScanOps() const { return namedScan; }
    mtk_repeat_scan_fn repeatScanOps() const { return repeatScan; }
    mtk_core_home_noise_fn homeNoiseOps() const { return homeNoise; }
    bool supportsOwe() const { return oweSupported; }
    mtk_core_association_phy_fn associationPhy() const { return currentPhy; }
    const mtk_sae_menu_ops *menuSaeOps() const { return menuSae; }
    void *coreHandle() const { return core; }
    IOService *coreService() const { return coreProvider; }
    IOWorkLoop *coreLoop() const { return provLoop; }
    bool tryRf3Snapshot(mtk_rf3_channels &snapshot, Rf3Read &status);
    uint16_t requestedCountry() const { return __atomic_load_n(&rf3OsCountry, __ATOMIC_ACQUIRE); }
    bool hasBootCountry() const { return bootCountryConfigured; }
    void publishRf3Evidence();
    void noteRf3Reply(unsigned slot, Rf3Read status, unsigned flags, unsigned result) {
        rf3Evidence.reply(slot, status, flags, result);
    }
    const uint8_t *stationAddress() const { return mac; }

private:
    bool sixHardwareReady(unsigned slot);
    static IOReturn gatedRf3Snapshot(OSObject *owner, void *data, void *, void *, void *);
    static IOReturn gatedSetCountry(OSObject *owner, void *rc, void *, void *, void *);
    bool makeLogger(IOService *owner);
    bool makeFaultReporter(IOService *owner);
    void startCapturePipes(IOService *owner);   // after the interface bound the core: CCDataPipe::start creates the notify timer
    bool makeInterface();
    void dropInterface();

    const mtk_core_ops_v3 *ops = nullptr;
    const mtk_core_ops_v4 *ops4 = nullptr;
    const mtk_core_ops_v5 *ops5 = nullptr;
    const mtk_core_ops_v6 *ops6 = nullptr;
    void *core = nullptr;
    const mtk_sae_menu_ops *menuSae = nullptr;
    const mtk_partial_scan_ops *partialScan = nullptr, *passiveScan = nullptr, *restrictedScan = nullptr;
    mtk_queued_active_scan_fn queuedActiveScan = nullptr;
    mtk_six_home_scan_fn sixHomeScan = nullptr;
    const mtk_named_scan_ops *namedScan = nullptr;
    mtk_rnr_source_fn rnrSource = nullptr;
    mtk_repeat_scan_fn repeatScan = nullptr;
    mtk_core_home_noise_fn homeNoise = nullptr;
    mtk_core_association_phy_fn currentPhy = nullptr;
    bool ehtSupported = false;
    bool oweSupported = false;
    const mtk_subset_scan_ops *subsetScan = nullptr;
    IOWorkLoop *provLoop = nullptr;         // the core's work loop (retained)
    IOService *coreProvider = nullptr;       // retained hardware service behind the Wi-Fi provider
    const char *hardwareModel = "MediaTek MT7925";
    IO80211WorkQueue *wq = nullptr;
    CCPipe *logPipe = nullptr;
    CCStream *logStream = nullptr;          // a CCLogStream (options type 0)
    CCPipe *dataPipe = nullptr;
    CCStream *dataStream = nullptr;         // a CCDataStream (options type 1)
    CCFaultReporter *ccFault = nullptr;
    IO80211FaultReporter *fault = nullptr;
    MtkWlanNativeIf *iface = nullptr;
    uint8_t mac[6] = {};
    uint32_t powerState = 0;                // what userland last set (apple80211_power_data +8)
    uint8_t apCountry[3] = {0, 0, 0};       // Country element of the associated AP (802.11d), reported until macOS sets one
    uint32_t rejected = 0;
    // AWDL observability (phase 1): counts the Family's unanswered AWDL-family
    // card ioctls so their traffic is visible without changing behaviour.
    uint32_t awdlSeen = 0;
    uint32_t awdlFull[24];                   // full 32-bit cmd values seen for the AWDL family
    uint8_t awdlFullCnt = 0;
    struct RejCode { uint16_t code; uint16_t count; };
    RejCode rejCodes[16] = {};
    void noteRejected(int cmd);
    void publishRejected();
    void recordAwdlCmd(uint32_t cmd);   // AWDL observability: distinct full cmd values
    bool capsTraced = false;
    // AWDL bring-up (2026-11-08): role-6 virtual interface. Created once, 5 s after
    // the Family first talks to us (its own engine needs the controller up).
    MtkAwdlInterface *awdlIface = nullptr;
    bool awdlCreateScheduled = false;
    bool awdlStarted = false;   // start() runs once; the Family may re-issue the create

    IOCommandGate *rf3ReadGate = nullptr; // registered before publishing the IO80211 controller
    MtkRf3Evidence rf3Evidence;
    uint8_t attachRf3 = 0;  // immutable after start, private provider hardware evidence only
    bool bootCountryConfigured = false; // immutable scheduling hint, never grants channels
    uint32_t rf3CountryAuthority = 0; // source flag at bit 16 and alpha2, updated on the provider gate
    uint16_t rf3OsCountry = 0; // zero until the OS supplies its first country
};
