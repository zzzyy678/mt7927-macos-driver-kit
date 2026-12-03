// SPDX-License-Identifier: ISC
#pragma once
#include <stdint.h>
#include <string.h>

struct MtkAuthAir {
    // PID 3 is ordinary traffic, 4 is ADDBA, 64..127 are scan wakes.
    // A PID is never reused during this driver lifetime, even across FW reloads.
    enum : unsigned { first=16, limit=64 };
    struct Frame { uint32_t epoch,attempt; uint8_t band,channel,peer[6]; };
    Frame frames[limit-first]{};
    unsigned next=first;

    static bool openRequest(const uint8_t *p,unsigned n,const uint8_t *mac,const uint8_t *peer) {
        return n==30 && p[0]==0xb0 && !p[1] && !memcmp(p+4,peer,6) &&
               !memcmp(p+10,mac,6) && !memcmp(p+16,peer,6) &&
               !p[24] && !p[25] && p[26]==1 && !p[27] && !p[28] && !p[29];
    }
    unsigned reserve(uint32_t epoch,uint32_t attempt,uint8_t band,uint8_t ch,const uint8_t *peer) {
        if (next==limit) return 0;
        const unsigned id=next++;
        auto &frame=frames[id-first];
        frame.epoch=epoch; frame.attempt=attempt; frame.band=band; frame.channel=ch;
        memcpy(frame.peer,peer,6);
        return id;
    }
    const Frame *get(unsigned id) const {
        return id>=first && id<next ? &frames[id-first] : nullptr;
    }
};
