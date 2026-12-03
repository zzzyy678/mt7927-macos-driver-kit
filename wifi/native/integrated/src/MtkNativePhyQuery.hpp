// SPDX-License-Identifier: ISC
#pragma once

#include "MtkCoreApi.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/errno.h>

namespace mtkNativePhy {
constexpr uint32_t get64 = 0xc02869c9;

// The 25G241 BSD socket layer has copied this outer request into the kernel.
// Its payload address still belongs to the caller.
struct Request64 {
    char interfaceName[16];
    uint32_t type, value, length, padding;
    uint64_t payload;
};
static_assert(sizeof(Request64) == 40 && offsetof(Request64, type) == 16 &&
              offsetof(Request64, length) == 24 && offsetof(Request64, payload) == 32);

struct Reply {
    uint32_t version, supported, active;
};
static_assert(sizeof(Reply) == 12 && offsetof(Reply, active) == 8);

inline bool matches(const Request64 &req, const char *name) {
    return req.type == 14 && req.value == 0 && req.length == sizeof(Reply) &&
           req.payload && req.payload <= INT64_MAX - (sizeof(Reply) - 1) &&
           strncmp(req.interfaceName, name, sizeof(req.interfaceName)) == 0;
}

inline bool activeMode(uint64_t token, uint32_t &active) {
    if (!token) { active = 0; return true; }
    if (!(token & 0xffffffffffffULL) || (token & 1)) return false;
    switch ((uint8_t)(token >> 48)) {
        case MTK_PHY_HT + 1:  active = 0x10; return true;
        case MTK_PHY_VHT + 1: active = 0x80; return true;
        case MTK_PHY_HE + 1:  active = 0x100; return true;
        case MTK_PHY_EHT + 1: active = 0x200; return true;
        case MTK_ASSOC_PHY_A: active = 2; return true;
        case MTK_ASSOC_PHY_B: active = 4; return true;
        case MTK_ASSOC_PHY_G: active = 8; return true;
        default: return false;
    }
}

// The original handler authorizes and fills the response. Change only its active
// word. If the association changed while the original handler or copyout ran,
// tell the caller to retry the complete snapshot.
template <class Snapshot, class CopyActive>
inline int finish(int result, uint64_t before, Snapshot snapshot, CopyActive copyActive) {
    if (result) return result;
    if (snapshot() != before) return EAGAIN;
    uint32_t active;
    if (!activeMode(before, active)) return result;
    int error = copyActive(active);
    if (error) return error;
    return snapshot() == before ? 0 : EAGAIN;
}
}
