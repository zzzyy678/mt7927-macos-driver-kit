// SPDX-License-Identifier: ISC
#include "MtkWlanNativeProvider.hpp"
#include "MtkCoreApi.h"
#include "MtkNativeAbi.hpp"
#include <IOKit/IOLib.h>
#include <pexpert/pexpert.h>

OSDefineMetaClassAndStructors(MtkWlanNativeProvider, IOService)

IOService *MtkWlanNativeProvider::probe(IOService *provider, SInt32 *score) {
    if (!IOService::probe(provider, score)) return nullptr;
    uint32_t on = 1;
    OSBoolean *enabled = OSDynamicCast(OSBoolean, getProperty("MtkNativeEnabled"));
    if (enabled) on = enabled->isTrue();
    PE_parse_boot_argn("mtknative", &on, sizeof(on));
    const char *why = nullptr;
    char buf[200];
    if (!on) {
        why = "disabled (MtkNativeEnabled false or boot-arg mtknative=0)";
    } else {
        MtkNativeAbiResult r = mtkNativeAbiCheck(version, OSDynamicCast(OSDictionary, getProperty("MtkNativeAbi")), mtkNativeClassSize);
        if (!r.ok) {
            snprintf(buf, sizeof(buf), "ABI not verified: %s", r.why);
            why = buf;
        } else {
            provider->setProperty("MtkNativeAbiBuild", r.build);
        }
    }
    if (why) {
        IOLog("MtkWlanNative: not starting, %s\n", why);
        decline(provider, why);
        return nullptr;
    }
    return this;
}

void MtkWlanNativeProvider::decline(IOService *core, const char *reason) {
    if (!core) return;
    core->setProperty("MtkNativeDeclined", reason);
    core->callPlatformFunction(MTK_CORE_FE_DECLINED, false, (void *)reason, nullptr, nullptr, nullptr);
}

bool MtkWlanNativeProvider::start(IOService *core) {
    if (!IOService::start(core)) {
        decline(core, "native provider start failed");
        return false;
    }
    queue = IO80211WorkQueue::workQueue();
    if (!queue) {
        decline(core, "no native provider work queue");
        IOService::stop(core);
        return false;
    }
    registerService(kIOServiceAsynchronous);
    return true;
}

IOWorkLoop *MtkWlanNativeProvider::getWorkLoop() const {
    return queue;
}

void MtkWlanNativeProvider::free() {
    // Clients and the superclass may still ask for our loop during teardown.
    IO80211WorkQueue *owned = queue;
    IOService::free();
    if (owned) owned->release();
}
