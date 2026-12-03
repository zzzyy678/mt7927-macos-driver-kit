// SPDX-License-Identifier: ISC
#pragma once
#include "MtkFwRingData.hpp"

struct MtkFwRingDelta {
    using H = MtkFwLogHeader;
    using D = MtkFwRingData;

    static const char *validate(const H &h) {
        if (!h.haveCommon || !h.haveSub || !h.restored || !h.exact5275() ||
            h.offset != H::wifiOffset || h.capacity != H::wifiCapacity)
            return "layout-unverified";
        if (h.internalWp < D::data || h.internalWp > D::data + H::wifiCapacity)
            return "pointers-unverified";
        if (h.wp ? !h.pointers() : h.rp != 0) return "pointers-unverified";
        return nullptr;
    }

    // The caller ties both successful captures to one firmware and association
    // epoch. No wrap counter was identified in the 5275 subheader. Work only
    // on a forward interval, then bind every read to the final hardware state.
    static const char *plan(const H &before, const H &after, D &span) {
        span = D{};
        if (const char *error = validate(before)) return error;
        if (const char *error = validate(after)) return error;
        if (before.wp && !after.wp) return "publication-transition";
        if (after.internalWp < before.internalWp ||
            after.rp < before.rp || after.wp < before.wp)
            return "wrap-or-reset";

        uint32_t start, end;
        if (after.wp) {
            end = after.wp - D::data;
            if ((before.wp && (before.rp > before.wp - D::data ||
                               before.internalWp < before.wp)) ||
                after.rp > end || after.internalWp < after.wp) return "wrap-or-reset";
            if (before.wp == after.wp) return "no-writer-progress";
            // Bytes below the old internal writer may already have existed
            // in the initial snapshot even when its publication WP was zero.
            // Skip those and any newly produced bytes since consumed.
            start = before.internalWp - D::data;
            if (start < after.rp) start = after.rp;
        } else {
            start = before.internalWp - D::data;
            end = after.internalWp - D::data;
            if (start == end) return "no-writer-progress";
            // Neither internal writer is a commit boundary. Leave a margin
            // at each observed position before comparing either payload copy.
            if (end - start <= 2u * D::guard) return "no-readable-delta";
            start += D::guard;
            end -= D::guard;
        }
        start = (start + 3u) & ~3u;
        end &= ~7u;
        if (start >= end) return "no-readable-delta";
        if (end - start > D::limit) start = end - D::limit;
        span.mode = after.wp ? D::Published : D::UnpublishedPrefix;
        span.rp = after.rp;
        span.wp = after.wp;
        span.iwp = after.internalWp;
        span.start = start;
        span.count = end - start;
        return nullptr;
    }
};
