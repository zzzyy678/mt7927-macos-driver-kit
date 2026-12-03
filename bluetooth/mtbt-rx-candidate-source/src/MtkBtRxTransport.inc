void MtkBt::fieldEvent(const uint8_t *bytes, uint32_t length) {
    IOSimpleLockLock(fieldLock);
    if (fc.active) {
        const uint64_t tick = nowMs();
        fc.framer.feed(bytes, length,
            [&]() -> uint8_t {
                return fc.window && tick < fc.began[fc.window - 1] + MtkBtRx::ObserveMs ? fc.window : 0;
            },
            [&](const uint8_t *b, unsigned size, uint8_t arrivalWindow) {
                if (b[0] == 0x0e && size >= 5) {
                    const uint16_t op = le16(b + 3);
                    if (op == 0 || (fc.opcode && op == fc.opcode)) fc.credits = b[2];
                    // Every command used by the RX test returns only Status.
                    if (!fc.opcode || op != fc.opcode || size != sizeof(fc.cc) || fc.complete)
                        return;
                    memcpy(fc.cc, b, sizeof(fc.cc));
                    fc.complete = true;
                    if (!b[5] && op == 0x2042) {
                        fc.window = fc.requestedWindow;
                        if (fc.window) fc.began[fc.window - 1] = tick;
                    }
                } else if (size >= 3 && b[0] == 0x3e && b[2] == 0x0d) {
                    if (arrivalWindow)
                        MtkBtRx::observeReport(fc.counts[arrivalWindow - 1], b, size);
                    else
                        ++fc.outside;
                } else if (size == 3 && b[0] == 0x3e && b[2] == 0x11 && fc.window) {
                    ++fc.timeouts[fc.window - 1];
                    fc.window = 0;
                }
            });
    }
    IOSimpleLockUnlock(fieldLock);
}

int MtkBt::fieldCommand(uint64_t end, const mt6639::Command& wire, uint8_t window, uint8_t *cc) {
    if (aborted() || nowMs() >= end || wire.length > 8 || window > 2) return -3;
    uint64_t deadline = nowMs() + 250;
    if (deadline > end) deadline = end;
    for (;;) {
        IOSimpleLockLock(fieldLock);
        const bool unusable = fc.poisoned || !fc.active;
        const bool send = !unusable && fc.credits > 0;
        if (send) {
            fc.opcode = wire.opcode;
            fc.requestedWindow = window;
            fc.complete = false;
            fc.credits = 0;
        }
        IOSimpleLockUnlock(fieldLock);
        if (unusable) return -4;
        if (send) break;
        if (aborted() || nowMs() >= deadline) return -3;
        IOSleep(2);
    }
    uint8_t packet[11] = {uint8_t(wire.opcode), uint8_t(wire.opcode >> 8), wire.length};
    memcpy(packet + 3, wire.parameters, wire.length);
    StandardUSB::DeviceRequest r = {};
    r.bmRequestType = 0x20;
    r.wLength = wire.length + 3;
    uint32_t done = 0;
    const IOReturn tx = intf->deviceRequest(r, packet, done, 100);
    int result = -2;
    if (tx == kIOReturnSuccess && done == r.wLength) {
        for (;;) {
            IOSimpleLockLock(fieldLock);
            if (fc.complete) {
                memcpy(cc, fc.cc, sizeof(fc.cc));
                fc.opcode = 0;
                IOSimpleLockUnlock(fieldLock);
                return cc[5];
            }
            IOSimpleLockUnlock(fieldLock);
            if (aborted() || nowMs() >= deadline) break;
            IOSleep(2);
        }
        result = -1;
    }
    IOSimpleLockLock(fieldLock);
    fc.poisoned = true;
    fc.opcode = 0;
    IOSimpleLockUnlock(fieldLock);
    return result;
}

int MtkBt::FieldIO::command(const char *tag, const mt6639::Command& wire, uint8_t window) {
    ccLength = 0;
    const int status = me->fieldCommand(end, wire, window, cc);
    if (status >= 0) ccLength = sizeof(cc);
    const size_t used = strlen(trace);
    snprintf(trace + used, sizeof(trace) - used, "%s%s(%04x)=%d",
             used ? " " : "", tag, wire.opcode, status);
    return status;
}
bool MtkBt::FieldIO::waitWindow(uint8_t window) {
    IOSimpleLockLock(me->fieldLock);
    const uint64_t start = me->fc.began[window - 1];
    IOSimpleLockUnlock(me->fieldLock);
    while (start && !me->aborted() && nowMs() < end) {
        IOSimpleLockLock(me->fieldLock);
        const bool active = me->fc.window == window;
        IOSimpleLockUnlock(me->fieldLock);
        if (!active) return false;
        if (nowMs() >= start + MtkBtRx::ObserveMs) return true;
        IOSleep(5);
    }
    return false;
}
bool MtkBt::FieldIO::drainGap() {
    IOSleep(80);
    return !me->aborted() && nowMs() < end;
}

void MtkBt::fieldBoot() {
    uint16_t vendor = 0, product = 0;
    if (!chip6639 || !usbVidPid(vendor, product) || vendor != 0x0489 || product != 0xe13a)
        return;
    setProperty("MtkBtFieldBuild", "20261128.rx1");
    if (!fieldResetDone || sectionsSent != 5 || sectionsSkipped != 0 || !fieldLock ||
        !opened || !intrPipe || !intrBuf || intrStop || aborted()) {
        setProperty("MtkBtFieldResult", "skipped: no fresh exclusive firmware session");
        return;
    }
    const uint64_t start = nowMs();
    IOSimpleLockLock(fieldLock);
    fc = FieldCapture{};
    fc.active = true;
    IOSimpleLockUnlock(fieldLock);
    fieldOrder.forget();
    FieldIO io(this, start + 6500);
    MtkBtRx::Outcome outcome;
    MtkBtRx::run(io, fieldOrder, outcome);
    IOSimpleLockLock(fieldLock);
    fc.active = false;
    memset(&fc.framer, 0, sizeof(fc.framer)); // never retain raw advertisements past the session
    IOSimpleLockUnlock(fieldLock);

    setProperty("MtkBtFieldResult", outcome.result);
    setProperty("MtkBtFieldTrace", io.trace);
    setProperty("MtkBtRxWindowMs", uint32_t(MtkBtRx::ObserveMs), 32);
    setProperty("MtkBtRxHardLimitMs", uint32_t(MtkBtRx::HardwareMs), 32);
    setProperty("MtkBtRxWindowACompleted", outcome.windowA ? kOSBooleanTrue : kOSBooleanFalse);
    setProperty("MtkBtRxWindowBCompleted", outcome.windowB ? kOSBooleanTrue : kOSBooleanFalse);
    setProperty("MtkBtRxFinalReset", outcome.restored ? kOSBooleanTrue : kOSBooleanFalse);
    setProperty("MtkBtRxOutsideEvents", fc.outside, 32);
    for (unsigned i = 0; i < 2; ++i) {
        const MtkBtRx::Counts& c = fc.counts[i];
        char summary[300];
        snprintf(summary, sizeof(summary),
                 "events=%u reports=%u matched=%u other=%u incomplete=%u truncated=%u reserved=%u "
                 "badAD=%u badEvent=%u rssiN=%u rssiMin=%d rssiMax=%d scanTimeouts=%u",
                 c.events,c.reports,c.matched,c.other,c.incomplete,c.truncated,c.reserved,
                 c.badAD,c.badEvent,c.rssiN,c.rssiMin,c.rssiMax,fc.timeouts[i]);
        setProperty(i ? "MtkBtRxB" : "MtkBtRxA", summary);
    }
    setProperty("MtkBtFieldElapsedMs", uint32_t(nowMs() - start), 32);
}
