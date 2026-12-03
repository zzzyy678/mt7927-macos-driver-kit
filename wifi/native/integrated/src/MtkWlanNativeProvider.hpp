// SPDX-License-Identifier: ISC
#pragma once
#include <IOKit/IOService.h>
#include "IO80211WorkQueue.h"

// A separate service for the Wi-Fi control plane. The parent MtkWlan keeps
// its existing hardware work loop, firmware operations and Ethernet fallback.
class MtkWlanNativeProvider : public IOService {
    OSDeclareDefaultStructors(MtkWlanNativeProvider)
public:
    IOService *probe(IOService *core, SInt32 *score) override;
    bool start(IOService *core) override;
    void free() override;
    IOWorkLoop *getWorkLoop() const override;
    IO80211WorkQueue *wifiQueue() const { return queue; }
    static void decline(IOService *core, const char *reason);
private:
    IO80211WorkQueue *queue = nullptr;
};
