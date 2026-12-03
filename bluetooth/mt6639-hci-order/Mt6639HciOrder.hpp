// SPDX-License-Identifier: ISC
// Copyright (C) 2026 watchthelight

#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mt6639 {

// Decoded HCI command, not a packed on-wire header. One owner serializes this
// instance with its real controller command queue and HCI command credits.
struct Command {
    uint16_t opcode;
    uint8_t length;
    uint8_t parameters[255];
};

enum class Plan {
    SendHost, SendExtraThenReplan, AwaitHostConsent, NeedHostSet, NeedHostAddress,
    NeedHostEventMask, Busy
};

enum class Reply { Other, Host, Extra };

class HciOrder {
public:
    HciOrder(uint16_t vendor, uint16_t product, uint16_t chip)
        : applicable_(vendor == 0x0489 && product == 0xe13a && chip == 0x6639) {}

    // Call only when able to enqueue one command. Send wire for either Send
    // result. For an extra command retain the original caller request and
    // re-plan it after the real completion. All other plans send nothing.
    Plan begin(const Command& host, bool hostAllowsExtra, Command& wire) {
        if (pending_ != Reply::Other)
            return Plan::Busy;
        if (!applicable_ || !tracked(host)) {
            wire = host;
            return Plan::SendHost;
        }
        const uint8_t* p = host.parameters;
        if (host.opcode == SetExtEnable && p[0] == 1) {
            // First check every handle, so an unresolvable member of a batch
            // does not cause a partial sequence of auxiliary writes.
            for (unsigned i = 0; i < p[1]; ++i) {
                const AddressState& set = addresses_[p[2 + 4 * i]];
                if (set.stage == WaitingForSet)
                    return Plan::NeedHostSet;
                if (set.stage == NeedNewAddress)
                    return Plan::NeedHostAddress;
            }
            for (unsigned i = 0; i < p[1]; ++i) {
                const uint8_t handle = p[2 + 4 * i];
                const AddressState& set = addresses_[handle];
                if (set.stage != ReadyToRetry)
                    continue;
                if (!hostAllowsExtra)
                    return Plan::AwaitHostConsent;
                Command retry = {SetAddress, 7, {handle}};
                memcpy(retry.parameters + 1, set.address, 6);
                return submit(retry, Reply::Extra, wire);
            }
        }
        if (host.opcode == SetExtScanEnable && p[0] == 1 && extendedScan_) {
            if (!haveMask_)
                return Plan::NeedHostEventMask;
            if (!(mask_[1] & ReportBit)) {
                if (!hostAllowsExtra)
                    return Plan::AwaitHostConsent;
                Command retry = {SetMask, 8, {}};
                memcpy(retry.parameters, mask_, sizeof(mask_));
                retry.parameters[1] |= ReportBit;
                return submit(retry, Reply::Extra, wire);
            }
        }
        // Always submit the host's exact event mask. A separately consented
        // correction is eligible only before an actual extended scan enable.
        return submit(host, Reply::Host, wire);
    }

    // Decoded event bytes begin with event code, not an H4 packet type.
    // This only observes/classifies. Deliver the original event, including
    // status and command credits, to its submitter; deliver Other normally.
    Reply observe(const uint8_t* event, size_t size) {
        if (pending_ == Reply::Other || !event || size < 6 ||
            event[0] != 0x0e || size != 2u + event[1] ||
            (uint16_t(event[3]) | (uint16_t(event[4]) << 8)) != submitted_.opcode)
            return Reply::Other;
        // A successful LE Set Extended Advertising Parameters also returns
        // the selected TX power. A truncated response cannot create a set.
        if (submitted_.opcode == SetParams && event[5] == 0 && size < 7)
            return Reply::Other;
        const Reply origin = pending_;
        finish(event[5], origin);
        submitted_ = {};
        pending_ = Reply::Other;
        return origin;
    }

    // Transport loss, timed-out command, or ownership change. The adapter
    // must quiesce/drain the old queue before accepting a new epoch: HCI
    // Command Complete carries an opcode but no transaction or handle ID.
    void forget() {
        memset(addresses_, 0, sizeof(addresses_));
        memset(mask_, 0, sizeof(mask_));
        haveMask_ = false;
        extendedScan_ = false;
        submitted_ = {};
        pending_ = Reply::Other;
    }

private:
    enum : uint16_t { Reset = 0x0c03, SetMask = 0x2001, SetAddress = 0x2035,
        SetParams = 0x2036, SetExtEnable = 0x2039, RemoveSet = 0x203c,
        ClearSets = 0x203d, SetExtScanParams = 0x2041, SetExtScanEnable = 0x2042 };
    static constexpr uint8_t ReportBit = 0x10; // bit 12 in little-endian LE Event Mask
    enum Stage : uint8_t { NoRetry, WaitingForSet, ReadyToRetry, NeedNewAddress };
    struct AddressState { Stage stage; uint8_t address[6]; };
    static constexpr unsigned HandleCount = 0xf0;
    AddressState addresses_[HandleCount] = {};
    uint8_t mask_[8] = {};
    bool haveMask_ = false;
    bool extendedScan_ = false;
    const bool applicable_;
    Reply pending_ = Reply::Other;
    Command submitted_ = {};

    // Unknown opcodes and malformed commands go unchanged to the normal host
    // queue. They cannot index a set or install state in this helper.
    static bool tracked(const Command& cmd) {
        const uint8_t* p = cmd.parameters;
        switch (cmd.opcode) {
        case Reset: case ClearSets: return cmd.length == 0;
        case SetMask: return cmd.length == 8;
        case SetAddress: return cmd.length == 7 && p[0] < HandleCount;
        case SetParams: return cmd.length == 25 && p[0] < HandleCount;
        case RemoveSet: return cmd.length == 1 && p[0] < HandleCount;
        case SetExtEnable: {
            if (cmd.length < 2 || p[0] > 1 || cmd.length != 2u + 4u * p[1])
                return false;
            uint8_t seen[HandleCount / 8] = {};
            for (unsigned i = 0; i < p[1]; ++i) {
                const uint8_t handle = p[2 + 4 * i];
                if (handle >= HandleCount) return false;
                const uint8_t bit = uint8_t(1u << (handle % 8));
                if (seen[handle / 8] & bit) return false;
                seen[handle / 8] |= bit;
            }
            return p[0] == 0 || p[1] != 0;
        }
        case SetExtScanParams: {
            if (cmd.length < 3 || !p[2] || (p[2] & ~0x05u)) return false;
            const unsigned phys = (p[2] & 1u) + ((p[2] >> 2) & 1u);
            return cmd.length == 3u + 5u * phys;
        }
        case SetExtScanEnable: return cmd.length == 6 && p[0] <= 1;
        default: return false;
        }
    }

    Plan submit(const Command& cmd, Reply origin, Command& wire) {
        wire = cmd;
        submitted_ = cmd;
        pending_ = origin;
        return origin == Reply::Extra ? Plan::SendExtraThenReplan : Plan::SendHost;
    }

    void finish(uint8_t status, Reply origin) {
        const uint8_t* p = submitted_.parameters;
        switch (submitted_.opcode) {
        case Reset:
            if (status == 0) forget();
            break;
        case ClearSets:
            if (status == 0) memset(addresses_, 0, sizeof(addresses_));
            break;
        case RemoveSet:
            if (status == 0) addresses_[p[0]] = {};
            break;
        case SetAddress: {
            AddressState& set = addresses_[p[0]];
            set = {};
            if (status == 0x42 && origin == Reply::Host) {
                memcpy(set.address, p + 1, sizeof(set.address));
                set.stage = WaitingForSet;
            } else if (status != 0) {
                set.stage = NeedNewAddress;
            }
            break;
        }
        case SetParams: {
            AddressState& set = addresses_[p[0]];
            if (status != 0) {
                // A failed create/reconfigure does not establish a lifetime.
                const bool needed = set.stage != NoRetry;
                set = {};
                if (needed) set.stage = NeedNewAddress;
            } else if (p[10] != 1) {
                set = {}; // capture showed own-address type 1 only
            } else if (set.stage == WaitingForSet) {
                set.stage = ReadyToRetry;
            }
            break;
        }
        case SetMask:
            haveMask_ = status == 0;
            if (haveMask_) memcpy(mask_, p, sizeof(mask_));
            else memset(mask_, 0, sizeof(mask_));
            break;
        case SetExtScanParams:
            if (status == 0) extendedScan_ = true;
            break;
        default:
            break;
        }
    }
};

} // namespace mt6639
