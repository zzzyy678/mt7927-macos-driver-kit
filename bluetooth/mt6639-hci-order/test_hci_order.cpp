// SPDX-License-Identifier: ISC
// Copyright (C) 2026 watchthelight

#include "Mt6639HciOrder.hpp"
#include <assert.h>
#include <stdio.h>

#ifdef NDEBUG
#error "This regression uses assert; compile with assertions enabled."
#endif

using namespace mt6639;

namespace {
constexpr uint16_t reset = 0x0c03, mask = 0x2001, address = 0x2035, params = 0x2036,
    enable = 0x2039, removeSet = 0x203c, clearSets = 0x203d, scanParams = 0x2041,
    scanEnable = 0x2042;

HciOrder board() { return HciOrder(0x0489, 0xe13a, 0x6639); }

Command setAddress(uint8_t handle, uint8_t tag) {
    return {address, 7, {handle, tag, 2, 3, 4, 5, 0xc0}};
}
Command setParams(uint8_t handle, uint8_t ownType = 1) {
    Command c = {params, 25, {handle}};
    c.parameters[10] = ownType;
    return c;
}
Command setEnable(uint8_t handle) { return {enable, 6, {1, 1, handle, 0, 0, 0}}; }
Command setMask(uint8_t first = 0xff, uint8_t second = 0x03) {
    return {mask, 8, {first, second, 0x80, 0x24, 0x77, 0x91, 0xd5, 0x01}};
}

Reply reply(HciOrder& order, uint16_t op, uint8_t status = 0) {
    uint8_t event[] = {0x0e, 4, 1, uint8_t(op), uint8_t(op >> 8), status, 13};
    size_t length = 6;
    if (op == params && status == 0) { ++length; ++event[1]; }
    return order.observe(event, length);
}
void same(const Command& actual, const Command& expected) {
    assert(actual.opcode == expected.opcode && actual.length == expected.length);
    assert(memcmp(actual.parameters, expected.parameters, actual.length) == 0);
}
void host(HciOrder& order, const Command& req, uint8_t status = 0) {
    Command wire{};
    assert(order.begin(req, true, wire) == Plan::SendHost);
    same(wire, req);
    assert(reply(order, req.opcode, status) == Reply::Host);
}

// Replay the real ordering with synthetic addresses and mask octets. The
// capture identifies handles, address type, mask bit, commands and status;
// it deliberately does not contain the actual addresses or full mask.
void capturedFailure() {
    auto order = board();
    Command wire{};
    const Command extParams = {scanParams, 8, {0, 0, 1, 0, 0x10, 0, 0x10, 0}};
    const Command extOn = {scanEnable, 6, {1}};
    const Command maskBefore = setMask();
    host(order, maskBefore);
    host(order, extParams);
    host(order, setAddress(0, 0x11), 0x42);
    host(order, setAddress(2, 0x22), 0x42);
    const Command globalAddress = {0x2005, 6, {9, 9, 9, 9, 9, 0xc0}};
    assert(order.begin(globalAddress, true, wire) == Plan::SendHost);
    same(wire, globalAddress);
    assert(reply(order, globalAddress.opcode) == Reply::Other);

    assert(order.begin(extOn, false, wire) == Plan::AwaitHostConsent);
    assert(order.begin(extOn, true, wire) == Plan::SendExtraThenReplan);
    same(wire, setMask(0xff, 0x13));
    assert(order.begin(extOn, true, wire) == Plan::Busy);
    assert(reply(order, address) == Reply::Other);
    assert(reply(order, mask) == Reply::Extra);
    host(order, extOn);

    host(order, setParams(3));
    host(order, setAddress(3, 0x33));
    host(order, setEnable(3));
    host(order, setParams(0));
    const Command data = {0x2037, 4, {0, 3, 1, 0}};
    assert(order.begin(data, true, wire) == Plan::SendHost);
    same(wire, data);
    assert(reply(order, data.opcode) == Reply::Other);
    assert(order.begin(setEnable(0), false, wire) == Plan::AwaitHostConsent);
    assert(order.begin(setEnable(0), true, wire) == Plan::SendExtraThenReplan);
    same(wire, setAddress(0, 0x11));
    uint8_t unrelated[] = {0x0f, 4, 0, 1, 0x35, 0x20};
    assert(order.observe(unrelated, sizeof(unrelated)) == Reply::Other);
    assert(order.begin(setEnable(0), true, wire) == Plan::Busy);
    assert(reply(order, address) == Reply::Extra);
    // Whatever result the real enable receives is returned to its host.
    host(order, setEnable(0), 0x12);
    host(order, setEnable(0));
    assert(order.begin(setEnable(2), true, wire) == Plan::NeedHostSet);
    host(order, setParams(2));
    assert(order.begin(setEnable(2), true, wire) == Plan::SendExtraThenReplan);
    same(wire, setAddress(2, 0x22));
    assert(reply(order, address, 0x0c) == Reply::Extra);
    assert(order.begin(setEnable(2), true, wire) == Plan::NeedHostAddress);
    host(order, setAddress(2, 0x72));
    host(order, setEnable(2));
}

void lifecycle() {
    Command wire{};
    auto order = board();
    const Command batch = {enable, 10, {1, 2, 2, 0, 0, 0, 0, 0, 0, 0}};
    for (uint8_t h = 0; h <= 2; h += 2) {
        host(order, setAddress(h, uint8_t(0xaa + h)), 0x42);
        host(order, setParams(h));
    }
    assert(order.begin(batch, true, wire) == Plan::SendExtraThenReplan);
    same(wire, setAddress(2, 0xac));
    assert(reply(order, address) == Reply::Extra);
    assert(order.begin(batch, true, wire) == Plan::SendExtraThenReplan);
    same(wire, setAddress(0, 0xaa));
    assert(reply(order, address) == Reply::Extra);
    host(order, batch);

    host(order, setAddress(0, 9), 0x42);
    host(order, setAddress(0, 10), 0x42); // newest address wins
    host(order, setParams(0));
    host(order, {removeSet, 1, {0}}, 0x0c);
    host(order, {clearSets, 0, {}}, 0x0c);
    host(order, {reset, 0, {}}, 0x0c);
    assert(order.begin(setEnable(0), true, wire) == Plan::SendExtraThenReplan);
    same(wire, setAddress(0, 10));
    assert(reply(order, address, 0x42) == Reply::Extra);
    assert(order.begin(setEnable(0), true, wire) == Plan::NeedHostAddress);
    host(order, {removeSet, 1, {0}});
    host(order, setParams(0));
    host(order, setEnable(0)); // expired bytes never reappear

    host(order, setAddress(1, 10), 0x42);
    host(order, setParams(1), 0x12);
    host(order, setParams(1));
    assert(order.begin(setEnable(1), true, wire) == Plan::NeedHostAddress);
    host(order, setParams(1, 0)); // public address needs no workaround
    host(order, setEnable(1));
    host(order, setAddress(1, 11), 0x42);
    host(order, {clearSets, 0, {}});
    host(order, setParams(1));
    host(order, setEnable(1));
    host(order, setAddress(1, 12), 0x42);
    host(order, {reset, 0, {}});
    host(order, setParams(1));
    host(order, setEnable(1));
}

void maskAndTransportErrors() {
    Command wire{};
    auto order = board();
    const Command scan = {scanParams, 8, {0, 0, 1, 0, 8, 0, 8, 0}};
    const Command extOn = {scanEnable, 6, {1}};
    host(order, scan, 0x11);
    host(order, {0x2042, 6, {1}}); // no accepted 2041, no inferred path
    host(order, setMask()); // an unsuccessful extended path changes no bits
    host(order, scan);
    host(order, {scanEnable, 6, {0}}); // never defer stopping a scan
    assert(order.begin(extOn, true, wire) == Plan::SendExtraThenReplan);
    assert(reply(order, mask, 0x0c) == Reply::Extra);
    assert(order.begin(extOn, true, wire) == Plan::NeedHostEventMask);
    Command supplied = setMask(0x53, 0x44);
    assert(order.begin(supplied, false, wire) == Plan::SendHost);
    same(wire, supplied);
    assert(reply(order, mask) == Reply::Host);
    assert(order.begin(extOn, false, wire) == Plan::AwaitHostConsent);
    assert(order.begin(extOn, true, wire) == Plan::SendExtraThenReplan);
    same(wire, setMask(0x53, 0x54));
    assert(reply(order, mask) == Reply::Extra);
    host(order, extOn);
    const Command clearMask = {mask, 8, {}};
    assert(order.begin(clearMask, false, wire) == Plan::SendHost);
    same(wire, clearMask);
    assert(reply(order, mask) == Reply::Host);
    assert(order.begin(extOn, false, wire) == Plan::AwaitHostConsent);
    host(order, setMask(0x80, 0x31)); // host itself installed bit 12
    host(order, extOn);
    host(order, {reset, 0, {}});
    host(order, supplied); // no extended scan confirmed in this epoch

    host(order, setAddress(1, 0x45), 0x42);
    assert(order.begin(setParams(1), true, wire) == Plan::SendHost);
    uint8_t shortReply[] = {0x0e, 4, 1, 0x36, 0x20, 0};
    assert(order.observe(shortReply, 6) == Reply::Other);
    assert(order.observe(shortReply, 5) == Reply::Other);
    assert(order.observe(nullptr, 6) == Reply::Other);
    assert(order.begin(setEnable(1), true, wire) == Plan::Busy);
    order.forget(); // caller drains the lost controller/queue first
    assert(reply(order, params) == Reply::Other);
    host(order, setEnable(1));
    Command invalid = {enable, 6, {1, 1, 0xff}};
    assert(order.begin(invalid, true, wire) == Plan::SendHost);
    same(wire, invalid);
    assert(reply(order, enable, 0x12) == Reply::Other);
    host(order, setAddress(0, 9), 0x42);
    host(order, setParams(0));
    Command duplicate = {enable, 10, {1, 2, 0, 0, 0, 0, 0, 0, 0, 0}};
    assert(order.begin(duplicate, true, wire) == Plan::SendHost);
    same(wire, duplicate);
    assert(reply(order, enable, 0x12) == Reply::Other);
    HciOrder other(0x0489, 0xe110, 0x6639);
    Command early = setAddress(0, 0x42);
    assert(other.begin(early, true, wire) == Plan::SendHost);
    same(wire, early);
    assert(reply(other, address, 0x42) == Reply::Other);
    assert(other.begin(setEnable(0), false, wire) == Plan::SendHost);
}
}

int main() {
    capturedFailure();
    lifecycle();
    maskAndTransportErrors();
    puts("MT6639 HCI ordering checks passed");
}
