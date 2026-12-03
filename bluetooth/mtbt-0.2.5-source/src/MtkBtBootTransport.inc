// Included after MtkBt is defined. The original interrupt-IN reader stays
// armed throughout. Never submit a second reader or fabricate an HCI event.
void MtkBt::fieldEvent(const uint8_t *b, uint32_t bytes) {
    IOSimpleLockLock(fieldLock);
    while (fc.active && bytes >= 2) {
        const unsigned size = 2u + b[1];
        if (size > bytes) break;
        if (b[0] == 0x0e && size >= 5) {
            const uint16_t op = le16(b + 3);
            if (op == 0 || (fc.opcode && op == fc.opcode)) fc.credits = b[2];
            if (fc.opcode && op == fc.opcode && size >= 6 && !fc.complete) {
                const unsigned extra = size - 6;
                unsigned wanted = 0;
                if (op == 0x1001 || op == 0x2018) wanted = 8;
                if (op == 0x203b || op == 0x2036) wanted = 1;
                if (b[5] != 0 || extra >= wanted) {
                    fc.status = b[5];
                    if (fc.status == 0 && wanted) memcpy(fc.data, b + 6, wanted);
                    fc.complete = true;
                }
            }
        } else if (b[0] == 0x3e && size == 8 && b[2] == 0x12 && b[4] == MtkBtBoot::TestHandle) {
            fc.terminated = true;
            fc.terminationStatus = b[3];
            fc.events = b[7];
        }
        b += size;
        bytes -= size;
    }
    IOSimpleLockUnlock(fieldLock);
}

int MtkBt::fieldCommand(uint64_t end, uint16_t op, const uint8_t *p, uint8_t len, uint8_t *reply) {
    if (aborted() || nowMs() >= end) return -3;
    uint64_t deadline = nowMs() + 220;
    if (deadline > end) deadline = end;
    for (;;) {
        IOSimpleLockLock(fieldLock);
        const bool unusable = fc.poisoned || !fc.active;
        const bool send = !unusable && fc.credits > 0;
        if (send) {
            fc.opcode = op;
            fc.complete = false;
            fc.credits = 0; // one outstanding command, even if more credits are offered
            memset(fc.data, 0, sizeof(fc.data));
        }
        IOSimpleLockUnlock(fieldLock);
        if (unusable) return -4;
        if (send) break;
        if (aborted() || nowMs() >= deadline) return -3;
        IOSleep(2);
    }
    uint8_t packet[3 + 25] = {};
    if (len > sizeof(packet) - 3) return -4; // all local calls are bounded
    packet[0] = op & 0xff;
    packet[1] = op >> 8;
    packet[2] = len;
    if (len) memcpy(packet + 3, p, len);
    StandardUSB::DeviceRequest r = {};
    r.bmRequestType = 0x20;
    r.wLength = len + 3;
    uint32_t done = 0;
    const IOReturn tx = intf->deviceRequest(r, packet, done, 100);
    int result = -2;
    if (tx == kIOReturnSuccess && done == r.wLength) {
        for (;;) {
            IOSimpleLockLock(fieldLock);
            if (fc.complete) {
                result = fc.status;
                memcpy(reply, fc.data, sizeof(fc.data));
                fc.opcode = 0;
                IOSimpleLockUnlock(fieldLock);
                return result;
            }
            IOSimpleLockUnlock(fieldLock);
            if (aborted() || nowMs() >= deadline) break;
            IOSleep(2);
        }
        result = -1;
    }
    IOSimpleLockLock(fieldLock);
    fc.poisoned = true; // lost command or completion: never match a late same-opcode event
    fc.opcode = 0;
    IOSimpleLockUnlock(fieldLock);
    return result;
}

int MtkBt::FieldIO::command(const char *tag, uint16_t op, const uint8_t *p, uint8_t len) {
    const int status = me->fieldCommand(end, op, p, len, reply);
    const size_t used = strlen(trace);
    snprintf(trace + used, sizeof(trace) - used, "%s%s(%04x)=%d",
             used ? " " : "", tag, op, status);
    return status;
}
void MtkBt::FieldIO::waitForTermination() {
    const uint64_t deadline = nowMs() + MtkBtBoot::DurationMs + 40;
    while (!me->aborted() && nowMs() < deadline && nowMs() < end) {
        IOSimpleLockLock(me->fieldLock);
        const bool finished = me->fc.terminated;
        IOSimpleLockUnlock(me->fieldLock);
        if (finished) break;
        IOSleep(5);
    }
}

void MtkBt::fieldBoot() {
    const OSNumber *mode = OSDynamicCast(OSNumber, getProperty("MtkBtFieldMode"));
    uint16_t vendor = 0, product = 0;
    const uint32_t fieldMode = mode ? mode->unsigned32BitValue() : 2;
    if ((fieldMode != 1 && fieldMode != 2) || !chip6639 || !usbVidPid(vendor, product) || vendor != 0x0489 || product != 0xe13a)
        return;
    setProperty("MtkBtFieldBuild", "20261128.1");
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
    FieldIO io(this, start + 3400);
    MtkBtBoot::Run state;
    MtkBtBoot::run(io, fieldMode == 2, state);
    IOSimpleLockLock(fieldLock);
    fc.active = false;
    const bool terminated = fc.terminated;
    const uint8_t terminationStatus = fc.terminationStatus, eventCount = fc.events;
    memset(fc.data, 0, sizeof(fc.data));
    IOSimpleLockUnlock(fieldLock);

    setProperty("MtkBtFieldResult", state.result);
    setProperty("MtkBtFieldTrace", io.trace);
    setProperty("MtkBtFieldTestHandle", uint32_t(MtkBtBoot::TestHandle), 32);
    setProperty("MtkBtFieldEnableAccepted", state.enableAccepted ? kOSBooleanTrue : kOSBooleanFalse);
    setProperty("MtkBtFieldHardLimitMs", uint32_t(MtkBtBoot::DurationMs), 32);
    setProperty("MtkBtFieldHardMaxEvents", uint32_t(MtkBtBoot::MaxEvents), 32);
    setProperty("MtkBtFieldTerminatedEvent", terminated ? kOSBooleanTrue : kOSBooleanFalse);
    if (terminated) {
        setProperty("MtkBtFieldTermStatus", uint32_t(terminationStatus), 32);
        setProperty("MtkBtFieldTermEventCount", uint32_t(eventCount), 32);
    }
    setProperty("MtkBtFieldTestRemoved", state.testRemoved ? kOSBooleanTrue : kOSBooleanFalse);
    setProperty("MtkBtFieldMayRetainTest", state.mayHaveTest ? kOSBooleanTrue : kOSBooleanFalse);
    setProperty("MtkBtFieldPreparedMask", uint32_t(state.prepared), 32);
    setProperty("MtkBtFieldUncertainMask", uint32_t(state.uncertain), 32);
    setProperty("MtkBtFieldElapsedMs", uint32_t(nowMs() - start), 32);
}
