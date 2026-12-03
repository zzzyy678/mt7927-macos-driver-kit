// Boot-only MT6639 interoperability probe. The transport is exclusively owned
// and freshly initialized; never use this sequence on an adopted controller.
#pragma once
#include <stdint.h>
namespace MtkBtBoot {
constexpr uint8_t TestHandle = 1;
constexpr uint16_t DurationMs = 1000;
constexpr uint8_t MaxEvents = 10;

struct Run {
    const char *result = "not started";
    bool testRemoved = false;
    bool mayHaveTest = false;
    bool enableAccepted = false;
    uint8_t prepared = 0, uncertain = 0;
};

inline void parameters(uint8_t (&p)[25], uint8_t handle, uint8_t properties) {
    p[0] = handle;
    p[1] = properties;
    p[3] = 0xa0; // 100 ms primary advertising interval, little endian
    p[6] = 0xa0;
    p[9] = 7;
    p[10] = 1; // random address for this set; no peer address
    p[19] = 0x7f; // controller selects TX power
    p[20] = 1; // primary LE 1M
    p[22] = 1; // secondary LE 1M
}

template <typename IO>
void run(IO& io, bool prime, Run& state) {
    if (io.command("version", 0x1001, nullptr, 0) != 0 ||
        io.command("sets", 0x203b, nullptr, 0) != 0 || io.reply[0] < 2) {
        state.result = "controller not ready or fewer than two sets";
        return;
    }
    if (io.command("rand", 0x2018, nullptr, 0) != 0) {
        state.result = "no controller random bytes";
        return;
    }
    uint8_t address[7] = {TestHandle};
    for (unsigned i = 0; i < 6; ++i) address[i + 1] = io.reply[i];
    address[6] |= 0xc0; // static random; make the 46-bit random part neither all 0 nor all 1
    address[1] = (address[1] & 0xfc) | 1;
    if (io.command("early", 0x2035, address, sizeof(address)) != 0x42) {
        state.result = "temporary handle not confirmed absent";
        return;
    }

    uint8_t p[25] = {};
    parameters(p, TestHandle, 0x10); // nonconnectable, nonscannable legacy advertising
    const int created = io.command("create", 0x2036, p, sizeof(p));
    if (created != 0) {
        state.mayHaveTest = created < 0;
        state.result = "temporary create failed";
        return;
    }
    state.mayHaveTest = true;
    // AD type 0x07, complete 128-bit UUID 1B6795DE-869A-4F5E-B546-269F1908C741.
    const uint8_t testData[] = {TestHandle, 3, 1, 18, 17, 7,
        0x41, 0xc7, 0x08, 0x19, 0x9f, 0x26, 0x46, 0xb5,
        0x5e, 0x4f, 0x9a, 0x86, 0xde, 0x95, 0x67, 0x1b};
    const uint8_t enable[] = {1, 1, TestHandle, DurationMs / 10, 0, MaxEvents};
    const uint8_t disable[] = {0, 1, TestHandle, 0, 0, 0};
    bool tested = io.command("uuidData", 0x2037, testData, sizeof(testData)) == 0 &&
                  io.command("address", 0x2035, address, sizeof(address)) == 0;
    if (tested) {
        state.enableAccepted = io.command("enable", 0x2039, enable, sizeof(enable)) == 0;
        tested = state.enableAccepted;
        if (tested) io.waitForTermination();
    }
    // A transport ambiguity closes the command stream. The finite enable
    // above bounds transmissions even if the controller never answers again.
    const int disabled = io.command("disable", 0x2039, disable, sizeof(disable));
    state.testRemoved = io.command("remove", 0x203c, &TestHandle, 1) == 0;
    state.mayHaveTest = !state.testRemoved;
    if (!tested || disabled != 0 || !state.testRemoved) {
        state.result = "probe or cleanup failed";
        return;
    }
    if (!prime) {
        state.result = "probe passed";
        return;
    }
    const uint8_t ids[] = {0, 2};
    for (unsigned i = 0; i < sizeof(ids); ++i) {
        const uint8_t h = ids[i];
        parameters(p, h, h == 0 ? 0x13 : 0x10);
        const int rc = io.command(h == 0 ? "prime0" : "prime2", 0x2036, p, sizeof(p));
        if (rc == 0) {
            state.prepared |= 1u << h;
            continue;
        }
        if (rc < 0) state.uncertain |= 1u << h;
        if ((state.prepared & 1u) && io.command("undo0", 0x203c, ids, 1) == 0)
            state.prepared &= ~1u;
        state.result = "disabled-set preparation incomplete";
        return;
    }
    state.result = "probe passed, handles 0 and 2 prepared disabled";
}
}
