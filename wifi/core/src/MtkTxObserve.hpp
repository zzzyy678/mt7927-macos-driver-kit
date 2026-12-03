// SPDX-License-Identifier: ISC
// Passive TX observability only. Never completes commands, frees tokens, supplies
// BA SSNs, updates the legacy rate/handshake state, or attributes an ACK to a packet.
// Callers retain the existing work-loop serialization contract.
#ifndef MTK_TX_OBSERVE_HPP
#define MTK_TX_OBSERVE_HPP
#include <stdint.h>
#include "MtkIoDiag.hpp"

struct MtkTxObserve {
    struct Lane {
        uint64_t prefixes = 0, eligible = 0, formatReject = 0, wcidReject = 0, pidReject = 0;
        uint64_t fixed = 0, qosKnown = 0, qos = 0, modes[16] = {};
        uint32_t lastSeen[8] = {}, lastEligible[8] = {};
    } packet, uni;
    uint64_t unicast = 0, multicast = 0, sampleRequested = 0;
    uint64_t queuedData = 0, queuedDataStatus = 0, queuedMgmtStatus = 0, queuedOtherStatus = 0;
    uint64_t queuedDataFixed = 0, queuedBadPid = 0;
    uint32_t lastDataStatusTxd[8] = {}; // 802.11 data includes EAPOL, not uniquely an Ethernet sample
    uint64_t packetCapacityReject = 0, eventCapacityReject = 0;
    uint32_t malformedOffset = 0;
    uint16_t malformedTag = 0xffff, malformedLength = 0xffff;
    uint64_t packetSource[3] = {}, eventSource[3] = {}, badSource = 0;
    uint64_t packetShort = 0, packetTailBytes = 0;
    uint64_t events = 0, eventWrongType = 0, eventSolicited = 0, eventShort = 0;
    uint64_t eventMalformed = 0, eventRawShort = 0, rawTlvs = 0, msgTlvs = 0, otherTlvs = 0;
    uint64_t rawExtraBytes = 0;
    // d81: bounded, layout-unverified tag0 (MSG) payload prefixes. The MT7927 firmware was
    // observed sending TX_DONE with tag0 only, while Linux decodes tag0 for MT7928 alone.
    // These bytes are retained for later analysis, never parsed into WCID/PID/status fields.
    uint32_t msgFirst[3][8] = {};
    uint16_t msgFirstLength[3] = {};
    uint32_t msgLast[8] = {};
    uint16_t msgLastLength = 0;
    uint64_t msgShortPayload = 0;
    // d82: bounded decode of the tag0 TX-done body under the MT7928 MSG hypothesis.
    // Fields are counted for analysis only; nothing here feeds txStatus, BA, rate control,
    // handshake state or SSN handling. The layout is supported by length + field-domain
    // consistency, not by an authoritative MT7927 contract.
    // d83: one decoded record, kept so the driver can optionally feed the sampled-status path.
    struct MsgRecord {
        bool valid = false;
        uint8_t pid = 0, status = 0, wcid = 0, count = 0, tid = 0, bw = 0;
        uint16_t rate = 0, seq = 0;
    };
    MsgRecord lastMsg;
    struct MsgDecode {
        uint64_t samples = 0, payloadMismatch = 0, wcidMismatch = 0, tidOutOfRange = 0, bwOutOfRange = 0;
        uint64_t statusAck = 0, statusOther = 0, pidTooSmall = 0, attemptsExceeded = 0;
        uint8_t lastPid = 0, lastStatus = 0, lastWcid = 0, lastTxCount = 0, lastTid = 0, lastBw = 0;
        uint16_t lastRate = 0, lastSeq = 0;
        uint32_t lastTxDelay = 0, lastTimestamp = 0, lastAppliedFlags = 0;
        uint64_t modeHist[16] = {};
    } msgDecode;
    static void msgDecodeOne(MsgDecode &d, const uint8_t *p, uint32_t payload, uint16_t apWcid, MsgRecord &rec) {
        rec = MsgRecord{};
        if (payload != 28) { ++d.payloadMismatch; return; }
        ++d.samples;
        d.lastPid = p[0]; d.lastStatus = p[1];
        d.lastSeq = (uint16_t)((uint16_t)p[3] << 8 | p[2]);
        d.lastWcid = p[4]; d.lastTxCount = p[5];
        d.lastRate = (uint16_t)((uint16_t)p[7] << 8 | p[6]);
        d.lastTid = p[9];
        d.lastBw = p[12];
        d.lastTxDelay = (uint32_t)p[16] | (uint32_t)p[17] << 8 | (uint32_t)p[18] << 16 | (uint32_t)p[19] << 24;
        d.lastTimestamp = (uint32_t)p[20] | (uint32_t)p[21] << 8 | (uint32_t)p[22] << 16 | (uint32_t)p[23] << 24;
        d.lastAppliedFlags = (uint32_t)p[24] | (uint32_t)p[25] << 8 | (uint32_t)p[26] << 16 | (uint32_t)p[27] << 24;
        if (d.lastWcid != apWcid) ++d.wcidMismatch;
        if (d.lastTid > 7) ++d.tidOutOfRange;
        if (d.lastBw > 3) ++d.bwOutOfRange;
        if (d.lastPid < 3) ++d.pidTooSmall;
        if (d.lastTxCount == 0 || d.lastTxCount > 32) ++d.attemptsExceeded;
        if (d.lastStatus == 0) ++d.statusAck; else ++d.statusOther;
        ++d.modeHist[(d.lastRate >> 6) & 15u];
        rec.pid = d.lastPid; rec.status = d.lastStatus; rec.wcid = d.lastWcid;
        rec.count = d.lastTxCount; rec.tid = d.lastTid; rec.bw = d.lastBw;
        rec.rate = d.lastRate; rec.seq = d.lastSeq;
        rec.valid = d.lastWcid == apWcid && d.lastTid <= 7 && d.lastBw <= 3 && d.lastPid >= 3;
    }
    uint32_t lastEventLength = 0, lastRawLength = 0;
    uint16_t lastRxdLength = 0, lastMcuLength = 0;
    uint8_t lastOption = 0, lastVersion = 0;

    static uint16_t u16(const uint8_t *p) { return (uint16_t)((uint16_t)p[1] << 8 | p[0]); }
    static uint32_t u32(const uint8_t *p) {
        return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
    }
    unsigned sourceIndex(uint8_t source) {
        if (MtkDispatchTrace::isData(source)) return MtkDispatchTrace::DATA;
        if (source == MtkDispatchTrace::UNKNOWN || source == MtkDispatchTrace::MCU) return source;
        ++badSource;
        return 0;
    }
    void dataQueued(bool mc, bool sample) {
        if (mc) ++multicast; else ++unicast;
        if (sample) ++sampleRequested;
    }
    // Inspect the actual 32-byte TXD immediately before the existing doorbell.
    // The descriptor contains no Ethernet/802.11 addresses, payload, key bytes or TXP pointers.
    void queue(const uint8_t *txd) {
        const uint32_t w1 = u32(txd + 4), w2 = u32(txd + 8), w5 = u32(txd + 20);
        const uint32_t type = (w2 >> 4) & 3u, subtype = w2 & 15u;
        const bool status = (w5 & (1u << 10)) != 0;
        if (type == 2 && (subtype == 0 || subtype == 8)) {
            ++queuedData;
            if (w1 & (1u << 31)) ++queuedDataFixed;
            if (status) {
                ++queuedDataStatus;
                if ((w5 & 255u) < 3) ++queuedBadPid;
                for (unsigned i = 0; i < 8; ++i) lastDataStatusTxd[i] = u32(txd + 4 * i);
            }
        } else if (status) {
            if (type == 0) ++queuedMgmtStatus; else ++queuedOtherStatus;
        }
    }
    // Copy at most 32 already-validated payload bytes, zero-padded into 8 dwords.
    // No interpretation: the layout of tag0 on this chip is unverified.
    void msgPrefix(const uint8_t *payloadBytes, uint32_t n) {
        const uint32_t payload = n - 4;
        const uint32_t avail = payload < 32 ? payload : 32;
        uint8_t tmp[32] = {};
        for (uint32_t i = 0; i < avail; ++i) tmp[i] = payloadBytes[i];
        uint32_t words[8];
        for (unsigned i = 0; i < 8; ++i) words[i] = u32(tmp + 4 * i);
        for (unsigned i = 0; i < 8; ++i) msgLast[i] = words[i];
        msgLastLength = (uint16_t)payload;
        if (msgTlvs >= 1 && msgTlvs <= 3) {
            const unsigned slot = (unsigned)(msgTlvs - 1);
            for (unsigned i = 0; i < 8; ++i) msgFirst[slot][i] = words[i];
            msgFirstLength[slot] = (uint16_t)payload;
        }
        if (payload < 4) ++msgShortPayload;
    }
    // Decode one bounded 8-DW prefix. Eligibility is a static format/WCID/PID
    // filter, NOT current-association ownership or an acknowledged attempt.
    static void prefix(Lane &lane, const uint8_t *p, uint16_t apWcid) {
        ++lane.prefixes;
        for (unsigned i = 0; i < 8; ++i) lane.lastSeen[i] = u32(p + 4 * i);
        const uint32_t *w = lane.lastSeen;
        const uint32_t format = (w[0] >> 23) & 3u;
        if (format > 1) { ++lane.formatReject; return; }
        if (((w[2] >> 16) & 0xfffu) != apWcid) { ++lane.wcidReject; return; }
        if ((w[3] >> 24) < 3) { ++lane.pidReject; return; }
        ++lane.eligible;
        for (unsigned i = 0; i < 8; ++i) lane.lastEligible[i] = w[i];
        ++lane.modes[(w[0] >> 6) & 15u];
        if (w[3] & (1u << 6)) ++lane.fixed;
        if (format == 0) { // F1 word5 is MPDU counts/bytes, not a QoS flag.
            ++lane.qosKnown;
            if (w[5] & (1u << 30)) ++lane.qos;
        }
    }
    void txsPacket(const uint8_t *p, uint32_t len, uint32_t capacity, uint8_t source, uint16_t apWcid) {
        ++packetSource[sourceIndex(source)];
        if (len > capacity) { ++packetCapacityReject; return; }
        if (!p || len < 16) { ++packetShort; return; }
        const uint32_t records = (len - 16) / 48;
        packetTailBytes += (len - 16) % 48;
        for (uint32_t i = 0; i < records; ++i) prefix(packet, p + 16 + 48 * i, apWcid);
    }
    // UNI_TX_DONE (EID 0x2d): RXD44 + reserved4 + TLVs. RAW tag1 contains
    // ver/reserved4 followed directly by a TXS prefix (NO extra 16-byte header).
    // Linux mt7925 forwards one raw record per TLV. Preserve version and extra
    // bytes; their semantics are not established here. Tag0 is MT7928-only.
    void event(const uint8_t *p, uint32_t len, uint32_t capacity, uint8_t source, uint16_t apWcid) {
        if (len > capacity) { ++eventCapacityReject; return; }
        if (!p || len < 44 || p[36] != 0x2d) return;
        ++events;
        ++eventSource[sourceIndex(source)];
        lastEventLength = len;
        lastOption = p[38];
        lastRxdLength = u16(p); lastMcuLength = u16(p + 32); // observed, not used as buffer authority
        const uint32_t rxd = u32(p);
        if ((rxd >> 27) != 7 || ((rxd >> 16) & 15u) == 1) { ++eventWrongType; return; }
        if (!(p[38] & 4u)) { ++eventSolicited; return; }
        if (len < 48) { ++eventShort; return; }
        // Validate the entire TLV envelope first. A malformed suffix must not
        // leave a partially credited event. Caller supplies actual accessible capacity;
        // descriptor/TLV declared lengths are not authority for memory beyond it.
        uint32_t off = 48;
        while (off < len) {
            if (len - off < 4) {
                malformedOffset = off; malformedTag = malformedLength = 0xffff;
                ++eventMalformed; return;
            }
            const uint32_t n = u16(p + off + 2);
            if (n < 4 || n > len - off || (u16(p + off) == 1 && n < 40)) {
                malformedOffset = off; malformedTag = u16(p + off); malformedLength = (uint16_t)n;
                if (n >= 4 && n <= len - off) ++eventRawShort; else ++eventMalformed;
                return;
            }
            off += n;
        }
        for (off = 48; off < len;) {
            const uint32_t n = u16(p + off + 2);
            const uint16_t tag = u16(p + off);
            if (tag == 1) {
                ++rawTlvs;
                lastVersion = p[off + 4];
                lastRawLength = n - 8;
                rawExtraBytes += n - 40;
                prefix(uni, p + off + 8, apWcid);
            } else if (tag == 0) {
                ++msgTlvs;
                msgPrefix(p + off + 4, n);
                msgDecodeOne(msgDecode, p + off + 4, n - 4, apWcid, lastMsg);
            }
            else ++otherTlvs;
            off += n;
        }
    }
};
#endif
