// SPDX-License-Identifier: ISC
#pragma once
#include "MtkFwLogHeader.hpp"

struct MtkFwRingData {
    using H = MtkFwLogHeader;
    enum Mode { None, Published, UnpublishedPrefix };
    static constexpr uint32_t data = H::base + H::wifiOffset + 32;
    static constexpr unsigned limit = 4096, chunk = 128, guard = 256;
    Mode mode = None;
    uint32_t rp = 0, wp = 0, iwp = 0, start = 0, count = 0;
    const char *label() const {
        return mode == Published ? "published" : mode == UnpublishedPrefix ? "unpublished-prefix" : "none";
    }
    const char *prepare(const H &h) {
        if (!h.haveSub || !h.restored || !h.exact5275()) return "layout-unverified";
        rp = h.rp; wp = h.wp; iwp = h.internalWp;
        if (rp >= H::wifiCapacity || iwp < data || iwp > data + H::wifiCapacity) return "pointers-unverified";
        if (!wp) {
            if (rp || iwp - data < guard + 8) return "no-prefix";
            const uint32_t historical = (iwp - data - guard) & ~7u;
            // Experimental observation of a fixed initial block, well behind
            // the internal writer. Never represented as committed records.
            mode = UnpublishedPrefix;
            count = historical < limit ? historical : limit;
        } else {
            if (!h.pointers()) return "pointers-unverified";
            const uint32_t end = wp - data;
            // Work on one unwrapped axis. Rounding wp down before deciding
            // wrap can turn a few uncommitted bytes into an apparent full ring.
            const uint32_t extendedEnd = end >= rp ? end : H::wifiCapacity + end;
            const uint32_t safeEnd = extendedEnd & ~7u;
            const uint32_t alignedStart = (rp + 3u) & ~3u;
            if (safeEnd <= alignedStart) return "no-committed-data";
            const uint32_t available = safeEnd - alignedStart;
            mode = Published;
            start = alignedStart % H::wifiCapacity;
            count = available < limit ? available : limit;
        }
        return nullptr;
    }
    // Recheck the evidence while the window belongs to us. The producer can
    // move between any two BAR operations; a changed witness discards both copies.
    template<class Read> bool witnessed(Read read) const {
        const uint32_t expect[] = {H::wifiOffset,H::wifiCapacity,H::mcuOffset,H::mcuCapacity,0,0,0,0};
        for (unsigned i = 0; i < 8; ++i)
            if (read(H::aperture + 4*i) != expect[i]) return false;
        return read(H::aperture+56) == H::magicA && read(H::aperture+60) == H::magicB &&
               read(H::aperture+64) == rp && read(H::aperture+68) == wp && read(H::aperture+72) == iwp;
    }
    uint32_t blockSize(uint32_t pos) const {
        if (pos >= count) return 0;
        const uint32_t tail = H::wifiCapacity - (start + pos) % H::wifiCapacity;
        uint32_t n = count - pos;
        if (n > chunk) n = chunk;
        if (n > tail) n = tail;
        const unsigned target = data + (start + pos) % H::wifiCapacity;
        const unsigned pageTail = H::page - (target % H::page);
        return n < pageTail ? n : pageTail;
    }
    // Private geometry is derived from a validated snapshot. The administrator
    // API exposes neither target, position nor size; pos is the driver's bounded loop.
    template<class Read, class Write>
    const char *block(Read read, Write write, uint32_t pos, uint8_t *dest, bool &restored) const {
        const uint32_t n = blockSize(pos);
        if (!dest || mode == None || !n || (pos & 3) || (n & 3)) return "invalid-span";
        return H::window(read, write, restored, [&](auto select) -> const char * {
            if (!select(H::base)) return "selector-mismatch";
            if (!witnessed(read)) return "metadata-changed";
            const uint32_t target = data + (start + pos) % H::wifiCapacity;
            if (!select(target)) return "selector-mismatch";
            for (unsigned i = 0; i < n; i += 4) {
                const uint32_t word = read(H::aperture + i);
                for (unsigned j = 0; j < 4; ++j) dest[i+j] = uint8_t(word >> (8*j));
            }
            if (!select(H::base)) return "selector-mismatch";
            return witnessed(read) ? nullptr : "metadata-changed";
        });
    }
};
