// <wtl> project: mtkwlan | file: src/MtkAttempt.hpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Integrated d67 attempt-bound join / handshake observation (lane A, repaired).
//
// What this replaces and why
// --------------------------
// d66 answered "how did the previous attempt end?" from four globals: hePrevHe was written as a literal 1 on the
// second attempt, hePrevM1 copied supp.m1 *after* secReset() had already zeroed it, hePrevDeauth copied the sticky
// lastHsReason, and the M2 ACK/NACK counters were a heuristic ("the first TX status record while joinState == 4").
// None of those is bound to an attempt. This lane has no verified provenance that binds a TX status record to a
// specific attempt's M2, so it records *what was observed* and keeps ACK/NACK explicitly unresolved instead of
// inventing a pairing.
//
// Shape
// -----
// One fixed-size record per join attempt (no allocation, no pointers, no time source of its own), a ring of the
// last four *finished* attempts, and a freeze-once rule: the first end boundary that runs wins, and every later
// boundary of the same attempt is ignored. That is what lets call sites capture the truth at the boundary that
// still has it - joinFail before joinTeardown, the deauth block before joinTeardown, secService's RSN-mismatch
// before its own joinTeardown(17), reload before its joinTeardown(0), stop before secReset - instead of reading
// state that the reset already destroyed.
//
// Schema 2 (integrated d67) adds the two things d66's lane A could not answer:
//   * a complete, bounded public readback of ALL FOUR finished records (MtkAttRec0..3), not just the newest
//     scalar set. The failed first HE attempt therefore stays readable after a later VHT success.
//   * per-record association-request mode (reqObs/reqHt/reqHe/req160), so the *initial* HE selection
//     (heSel) is never confused with the mode of the last Association Request actually queued after a
//     legacy retry. The request flags describe queuing (txMgmt success), NOT AP acceptance; a record with
//     reqObs == 0 means "no request was queued in this attempt", i.e. unknown mode, never "legacy".
//
// What is deliberately NOT here
// -----------------------------
// No parity/HE policy, no retry counts, no frame contents, no SSID/BSSID/MAC/key material, no causal A/B pairing,
// and no per-attempt verdict about the ACK: mtkAttAckAttribution() returns MTK_ATT_ACK_UNKNOWN by construction so
// the published value cannot drift into a claim.
#pragma once

#include <stdint.h>
#include <stddef.h>

// 2: MtkAttRec0..3 readback, per-record request mode, explicit validity. Bumped with the string layouts below.
constexpr uint32_t MTK_ATT_SCHEMA = 2;

// ---- end boundaries ---------------------------------------------------------------------------------
// Which boundary froze the record. UNKNOWN is never used for a finish; it is the "still open" marker.
enum : uint8_t {
    MTK_ATT_END_NONE = 0,
    MTK_ATT_END_UP = 1,        // joinUp(): port opened, attempt succeeded
    MTK_ATT_END_LOCAL = 2,     // joinFail() or secService's RSN mismatch: we chose to end it, with an MTK_JOIN_* code
    MTK_ATT_END_REMOTE = 3,    // a deauth/disassoc frame *from the AP* was seen; the reason came off the air
    MTK_ATT_END_TEARDOWN = 4,  // a local teardown with no observed remote cause (manager, supervisor, core call)
    MTK_ATT_END_SECRESET = 5,  // secReset() without a joinTeardown (driver stop)
    MTK_ATT_END_RELOAD = 6,    // reload(): the attempt was interrupted; the reload outcome is unknown at this freeze
};

// Why the attempt ended, in provenance terms. REMOTE_FRAME is only ever set from a parsed frame.
enum : uint8_t {
    MTK_ATT_CAUSE_NONE = 0,
    MTK_ATT_CAUSE_LOCAL_DECISION = 1,
    MTK_ATT_CAUSE_REMOTE_FRAME = 2,
};

// What `reason` means in the record (0xffff = none).
enum : uint8_t {
    MTK_ATT_REASON_NONE = 0,
    MTK_ATT_REASON_REMOTE = 1,   // reason taken from the received deauth/disassoc body
    MTK_ATT_REASON_LOCAL = 2,    // reason we put into our own deauth frame / chose locally
};

// Record flags: which values are actually attributable to this attempt. A clear bit means "not observed",
// which is not the same as zero - that distinction is the whole point of the HS/M1..M4 bits.
enum : uint8_t {
    MTK_ATT_F_FROZEN = 1u << 0,
    MTK_ATT_F_HS_ENTERED = 1u << 1,   // secStart() ran for this attempt: the supplicant counters belong to it
    MTK_ATT_F_M1 = 1u << 2,
    MTK_ATT_F_M2 = 1u << 3,
    MTK_ATT_F_M3 = 1u << 4,
    MTK_ATT_F_M4 = 1u << 5,
    MTK_ATT_F_TXM2 = 1u << 6,         // txM2 below counts messages 2 handed to the ring *inside this attempt*
    MTK_ATT_F_TXM4 = 1u << 7,
};

// Sentinels. They are deliberately not 0: "we do not know" and "we observed zero" are different facts.
constexpr uint32_t MTK_ATT_UNKNOWN32 = 0xffffffffu;
constexpr uint8_t MTK_ATT_UNKNOWN8 = 0xff;
constexpr uint16_t MTK_ATT_UNKNOWN16 = 0xffffu;
// ACK attribution is unresolved for every record (see mtkAttAckAttribution). 0xff, not 0.
constexpr uint8_t MTK_ATT_ACK_UNKNOWN = 0xff;

// Request-mode tri-state: 0/1 when a request was queued, UNKNOWN8 when reqObs == 0.
constexpr uint8_t MTK_ATT_REQ_UNKNOWN = 0xff;

// Raw supplicant counters, copied by the call site at the boundary (never read back later: secReset clears them).
struct MtkAttCounts {
    uint32_t m1, m2, m3, m4;
};

struct MtkAttRecord {
    uint32_t seq = 0;        // monotonic attempt sequence, 0 never used (wrap: 0xffffffff -> 1)
    uint32_t epoch = 0;      // firmware epoch this attempt lived in; +1 per reload, success or failure
    uint32_t tick = 0;       // caller's tick at the boundary (the start tick is not kept: see `end`)
    uint32_t m1 = 0, m2 = 0, m3 = 0, m4 = 0;
    uint32_t txM2 = 0, txM4 = 0;
    uint32_t result = 0xffffffffu;   // MTK_JOIN_* when the boundary knew one, else unknown
    uint32_t aux = 0;                // boundary-specific: reload rc, currently
    uint16_t reason = 0xffff;
    uint8_t end = MTK_ATT_END_NONE;
    uint8_t cause = MTK_ATT_CAUSE_NONE;
    uint8_t reasonKind = MTK_ATT_REASON_NONE;
    uint8_t endState = 0xff;         // joinState at the freeze boundary
    uint8_t flags = 0;
    uint8_t band = 0xff, ch = 0xff, bw = 0xff;   // 0xff: unknown (never guessed)
    uint8_t heElig = 0xff;           // MTK_HE_* eligibility *before* the parity fallback rewrite
    uint8_t heSel = 0xff;            // MTK_HE_* INITIAL selection for that attempt (not the final link mode)
    uint8_t h160 = 0xff;             // 160 MHz initially selected (0/1), 0xff unknown
    uint8_t rsn = 0xff;              // RSN (WPA2-PSK) target (0/1), 0xff unknown
    uint8_t ok = 0xff;               // boundary outcome where it has one (reload: always 0xff at the freeze), else 0xff
    // Schema 2: the mode of the last Association Request that was actually queued (txMgmt success) in this
    // attempt. Queuing is not AP acceptance, and this is NOT the negotiated mode: MtkAttEnd/MtkAttBw and the
    // eventual link are separate facts.
    uint8_t reqObs = 0;              // 0 = no request queued (mode unknown); 1 = at least one queued
    uint8_t reqHt = MTK_ATT_REQ_UNKNOWN;
    uint8_t reqHe = MTK_ATT_REQ_UNKNOWN;
    uint8_t req160 = MTK_ATT_REQ_UNKNOWN;
    uint8_t pad = 0;
};

// Sequence arithmetic that survives the uint32 wrap (serial-number comparison).
static inline uint32_t mtkAttSeqNext(uint32_t s) {
    s++;
    return s ? s : 1u;               // 0 is reserved for "no attempt"
}

static inline bool mtkAttSeqNewer(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }

// Deliberately constant: this lane has no provenance that binds a TX status record to a specific attempt's M2
// (the TXP token is not the TXS PID; txQueue writes a constant PID 3). Published as MtkAttAckAttr so the absence
// is visible, not implied. NEVER treat this as "no ACK was received".
static inline uint8_t mtkAttAckAttribution(const MtkAttRecord &) { return MTK_ATT_ACK_UNKNOWN; }

// ---- serialization (compiled into the kext and into the host test: one copy) ------------------------
//
// One record, comma-separated, fixed field order, no locale-dependent formatting:
//   schema,seq,epoch,endTick,cause,end,reasonKind,reason,result,endState,band,ch,bw,rsn,
//   heElig,heSel,he160,validBits,m1,m2,m3,m4,txM2,txM4,ack,reqObs,reqHt,reqHe,req160
// 29 values; unknown values are the sentinels above (0xff / 0xffff / 0xffffffff), never a fabricated 0. Counts are
// published even when their validity bit is clear (the bit, not the number, says whether they are attributable).
//
// Worst-case length proof, one field at a time (max digits): schema 1, seq 10, epoch 10, tick 10, cause 3, end 3,
// reasonKind 3, reason 5, result 10, endState 3, band 3, ch 3, bw 3, rsn 3, heElig 3, heSel 3, he160 3, flags 3,
// m1..m4 4*10, txM2 10, txM4 10, ack 3, reqObs 3, reqHt 3, reqHe 3, req160 3 = 157 digits; plus 28 commas = 185,
// plus the NUL = 186 bytes. MTK_ATT_REC_BUF (192) therefore always suffices, with six bytes of headroom; the host test
// proves exact-size success and one-byte-short failure, and canaries verify nothing is written past `cap`.
// Counters use the same validity rule as the MtkAtt scalars: a count whose flag bit is clear is 0xffffffff
// ("unknown"), never an observed zero. Observed zeros are published only when the corresponding bit is set.
// The helper is fail-closed: on a short buffer it writes an empty string and returns -1; it never reports a
// truncated record as usable. It uses only a local decimal writer (no stdio, no libc string calls) because this
// header is compiled into the kext as well as the host test, and the kernel TU must stay free of stdio.h/string.h.
constexpr size_t MTK_ATT_REC_BUF = 192;

static inline size_t mtkAttDecLen(uint32_t v) {
    size_t n = 1;
    while (v >= 10u) { v /= 10u; n++; }
    return n;
}

// Append one decimal value in place. pos is the current length; the NUL is maintained at buf[pos]. Returns false
// and clears the buffer on overflow, so a caller can never observe a partial record as valid.
static inline bool mtkAttAppendDec(char *buf, size_t cap, size_t &pos, uint32_t v) {
    const size_t n = mtkAttDecLen(v);
    if (pos + n >= cap) { buf[0] = '\0'; return false; }
    size_t p = pos + n;
    do {
        buf[--p] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0);
    pos += n;
    buf[pos] = '\0';
    return true;
}

static inline bool mtkAttAppendLit(char *buf, size_t cap, size_t &pos, const char *lit) {
    while (*lit) {
        if (pos + 1 >= cap) { buf[0] = '\0'; return false; }
        buf[pos++] = *lit++;
        buf[pos] = '\0';
    }
    return true;
}

static inline int mtkAttFormatRecord(const MtkAttRecord &r, char *buf, size_t cap) {
    if (!buf || cap == 0) return -1;
    buf[0] = '\0';
    size_t pos = 0;
    const uint32_t v[29] = {MTK_ATT_SCHEMA, r.seq, r.epoch, r.tick, r.cause, r.end, r.reasonKind, r.reason,
                            r.result, r.endState, r.band, r.ch, r.bw, r.rsn, r.heElig, r.heSel, r.h160,
                            r.flags,
                            (r.flags & MTK_ATT_F_M1) ? r.m1 : MTK_ATT_UNKNOWN32,
                            (r.flags & MTK_ATT_F_M2) ? r.m2 : MTK_ATT_UNKNOWN32,
                            (r.flags & MTK_ATT_F_M3) ? r.m3 : MTK_ATT_UNKNOWN32,
                            (r.flags & MTK_ATT_F_M4) ? r.m4 : MTK_ATT_UNKNOWN32,
                            (r.flags & MTK_ATT_F_TXM2) ? r.txM2 : MTK_ATT_UNKNOWN32,
                            (r.flags & MTK_ATT_F_TXM4) ? r.txM4 : MTK_ATT_UNKNOWN32,
                            (uint32_t)mtkAttAckAttribution(r), r.reqObs, r.reqHt, r.reqHe, r.req160};
    for (unsigned i = 0; i < 29; i++) {
        if (i != 0 && !mtkAttAppendLit(buf, cap, pos, ",")) return -1;
        if (!mtkAttAppendDec(buf, cap, pos, v[i])) return -1;
    }
    return (int)pos;
}

class MtkAttemptObserver {
public:
    static const uint8_t kDepth = 4;

    MtkAttemptObserver() { clearAll(); }

    void clearAll() {
        for (uint8_t i = 0; i < kDepth; i++) ring_[i] = MtkAttRecord();
        head_ = 0;
        count_ = 0;
        totalFinished_ = 0;
        seq_ = 0;
        epoch_ = 0;
        started_ = 0;
        dropped_ = 0;
        orphans_ = 0;
        lateTx_ = 0;
        txStatus_ = 0;
        reloads_ = 0;
        entered_ = false;
        mValid_ = 0;
        txM2_ = 0;
        txM4_ = 0;
        now_ = 0;
        open_ = MtkAttRecord();
        openValid_ = false;
    }

    // ---- attempt lifecycle -------------------------------------------------------------------------

    // joinStart(): a new attempt begins. If one is somehow still open its record is dropped (counted), never
    // merged: an attempt that never reached an end boundary must not borrow the next one's facts.
    void start(uint32_t now, uint8_t band, uint8_t ch, uint8_t bw, bool rsn, uint8_t heElig, uint8_t heSel,
               bool h160) {
        if (openValid_ && !(open_.flags & MTK_ATT_F_FROZEN)) dropped_++;
        seq_ = mtkAttSeqNext(seq_);
        open_ = MtkAttRecord();
        open_.seq = seq_;
        open_.epoch = epoch_;
        open_.tick = now;
        open_.band = band;
        open_.ch = ch;
        open_.bw = bw;
        open_.rsn = rsn ? 1 : 0;
        open_.heElig = heElig;
        open_.heSel = heSel;
        open_.h160 = h160 ? 1 : 0;
        openValid_ = true;
        started_++;
        now_ = now;
        entered_ = false;
        mValid_ = 0;
        txM2_ = 0;
        txM4_ = 0;
    }

    // secStart(): the supplicant was initialised for this attempt. Until this runs the mtk_supp counters carry
    // another attempt's numbers (or zeros from clear()), so they are not attributable and must stay unflagged.
    void secStart(uint32_t now) {
        if (!openActive()) return;
        entered_ = true;
        mValid_ = MTK_ATT_F_M1 | MTK_ATT_F_M2 | MTK_ATT_F_M3 | MTK_ATT_F_M4;
        txM2_ = 0;
        txM4_ = 0;
        now_ = now;
    }

    // secReset(): the counters are about to be zeroed. The attempt (if any) keeps its identity; only the
    // handshake attribution ends here.
    void secReset(uint32_t now) {
        entered_ = false;
        mValid_ = 0;
        now_ = now;
    }

    // Message 2 / message 4 handed to the TX ring. Counted only inside an attempt whose secStart ran; a rekey
    // message 2 after the attempt succeeded lands in lateTx_ and can never touch a frozen record.
    void txM2Queued(uint32_t now) {
        if (openActive() && entered_) txM2_++;
        else lateTx_++;
        now_ = now;
    }

    void txM4Queued(uint32_t now) {
        if (openActive() && entered_) txM4_++;
        else lateTx_++;
        now_ = now;
    }

    // A TXS record was decoded. Evidence only: it is never bound to an attempt (see mtkAttAckAttribution).
    void txStatusSeen(uint32_t now) {
        txStatus_++;
        now_ = now;
    }

    // sendAssoc(): a Management frame Association Request with these HT/HE/160 flags was handed to the TX ring.
    // Schema 2. This records *queuing* (txMgmt returned success), never AP acceptance, and the LAST queued
    // request of the attempt wins. If the attempt is already frozen (or none is open) the call is a no-op, so a
    // legacy retry that runs after joinUp/joinFail cannot rewrite a finished record.
    void assocRequestQueued(uint32_t now, bool ht, bool he, bool h160) {
        if (!openActive()) return;
        open_.reqObs = 1;
        open_.reqHt = ht ? 1 : 0;
        open_.reqHe = he ? 1 : 0;
        open_.req160 = h160 ? 1 : 0;
        now_ = now;
    }

    // ---- end boundaries: first one wins ------------------------------------------------------------

    bool endUp(uint32_t now, uint8_t state, uint32_t result, const MtkAttCounts &c) {
        return finish(MTK_ATT_END_UP, MTK_ATT_CAUSE_NONE, MTK_ATT_REASON_NONE, state, 0xffff, result, 0xff, 0, now, c,
                      true);
    }

    bool endLocal(uint32_t now, uint8_t state, uint32_t result, uint16_t localReason, const MtkAttCounts &c) {
        // 0 and 0xffff both mean "no reason was chosen"; only a real code is published, and as a local one.
        const bool hasReason = localReason != 0 && localReason != 0xffff;
        return finish(MTK_ATT_END_LOCAL, MTK_ATT_CAUSE_LOCAL_DECISION,
                      hasReason ? MTK_ATT_REASON_LOCAL : MTK_ATT_REASON_NONE, state,
                      hasReason ? localReason : (uint16_t)0xffff, result, 0xff, 0, now, c, true);
    }

    bool endRemoteDeauth(uint32_t now, uint8_t state, uint16_t reason, uint32_t result, const MtkAttCounts &c) {
        return finish(MTK_ATT_END_REMOTE, MTK_ATT_CAUSE_REMOTE_FRAME, MTK_ATT_REASON_REMOTE, state, reason, result, 0xff,
                      0, now, c, true);
    }

    bool endTeardown(uint32_t now, uint8_t state, uint16_t reason, uint32_t result, const MtkAttCounts &c) {
        const bool hasReason = reason != 0 && reason != 0xffff;
        return finish(MTK_ATT_END_TEARDOWN, MTK_ATT_CAUSE_LOCAL_DECISION,
                      hasReason ? MTK_ATT_REASON_LOCAL : MTK_ATT_REASON_NONE, state,
                      hasReason ? reason : (uint16_t)0xffff, result, 0xff, 0, now, c, true);
    }

    bool endSecReset(uint32_t now, uint8_t state, uint32_t result, const MtkAttCounts &c) {
        return finish(MTK_ATT_END_SECRESET, MTK_ATT_CAUSE_LOCAL_DECISION, MTK_ATT_REASON_NONE, state, 0xffff, result, 0xff,
                      0, now, c, false);
    }

    // reload(): the attempt it interrupted is frozen as "reload started, outcome unknown" (ok = 0xff, rc = unknown),
    // and *then* the firmware epoch is bumped. The record therefore carries the pre-bump epoch, which is the epoch
    // the attempt actually lived in; the current epoch (epoch()) is one higher after the call. A failed reload
    // leaves no later attempt, so bumping the epoch cannot hide anything.
    bool endReload(uint32_t now, uint8_t state, uint8_t ok, uint32_t rc, uint32_t result, const MtkAttCounts &c) {
        bool frozen = finish(MTK_ATT_END_RELOAD, MTK_ATT_CAUSE_LOCAL_DECISION, MTK_ATT_REASON_NONE, state, 0xffff, result,
                             ok, rc, now, c, false);
        epoch_++;
        reloads_++;
        return frozen;
    }

    // ---- queries -----------------------------------------------------------------------------------

    bool hasFinished() const { return count_ > 0; }
    uint8_t finishedCount() const { return count_; }
    uint32_t totalFinished() const { return totalFinished_; }

    // 0 = most recent finished attempt, up to finishedCount() - 1. nullptr when out of range.
    const MtkAttRecord *finished(uint8_t back) const {
        if (back >= count_) return nullptr;
        uint8_t idx = (uint8_t)((head_ + kDepth - 1u - back) % kDepth);
        return &ring_[idx];
    }

    bool lastFinished(MtkAttRecord *out) const {
        const MtkAttRecord *r = finished(0);
        if (!r) return false;
        *out = *r;
        return true;
    }

    bool openActive() const { return openValid_ && !(open_.flags & MTK_ATT_F_FROZEN); }
    const MtkAttRecord &current() const { return open_; }
    uint32_t attemptsStarted() const { return started_; }
    uint32_t droppedEvents() const { return dropped_; }
    uint32_t orphanEvents() const { return orphans_; }
    uint32_t lateTx() const { return lateTx_; }
    uint32_t txStatusCount() const { return txStatus_; }
    uint32_t reloadCount() const { return reloads_; }
    uint32_t epoch() const { return epoch_; }
    uint32_t nextSeq() const { return mtkAttSeqNext(seq_); }

private:
    bool finish(uint8_t end, uint8_t cause, uint8_t reasonKind, uint8_t state, uint16_t reason, uint32_t result,
                uint8_t ok, uint32_t aux, uint32_t now, const MtkAttCounts &c, bool countOrphan) {
        if (!openValid_) {
            if (countOrphan) orphans_++;
            return false;
        }
        if (open_.flags & MTK_ATT_F_FROZEN) return false;   // a second boundary of the same attempt: expected, ignored
        open_.end = end;
        open_.cause = cause;
        open_.reasonKind = reasonKind;
        open_.endState = state;
        open_.reason = reason;
        open_.result = result;
        open_.ok = ok;
        open_.aux = aux;
        open_.tick = now;
        if (entered_) {
            open_.m1 = c.m1;
            open_.m2 = c.m2;
            open_.m3 = c.m3;
            open_.m4 = c.m4;
            open_.txM2 = txM2_;
            open_.txM4 = txM4_;
            open_.flags |= (uint8_t)(mValid_ | MTK_ATT_F_HS_ENTERED);
            if (txM2_ != 0) open_.flags |= MTK_ATT_F_TXM2;   // a queued TX M2 exists (count observed)
            if (txM4_ != 0) open_.flags |= MTK_ATT_F_TXM4;
        }
        open_.flags |= MTK_ATT_F_FROZEN;
        ring_[head_] = open_;
        head_ = (uint8_t)((head_ + 1u) % kDepth);
        if (count_ < kDepth) count_++;
        totalFinished_++;
        return true;
    }

    MtkAttRecord ring_[kDepth];
    MtkAttRecord open_;
    uint8_t head_ = 0, count_ = 0;
    uint32_t totalFinished_ = 0;
    uint32_t seq_ = 0, epoch_ = 0;
    uint32_t started_ = 0, dropped_ = 0, orphans_ = 0, lateTx_ = 0, txStatus_ = 0, reloads_ = 0;
    uint32_t now_ = 0;
    uint8_t mValid_ = 0;
    uint32_t txM2_ = 0, txM4_ = 0;
    bool entered_ = false;
    bool openValid_ = false;
};

// One call site for the tick's deauth branch: the observed-remote vs locally-chosen distinction is decided here,
// from the provenance flag the RX path sets, not from the reason value (a reason of 0 is not proof of anything).
static inline bool mtkAttEndFromDeauth(MtkAttemptObserver &o, uint32_t now, uint8_t state, uint16_t reason,
                                       bool observedRemote, uint32_t result, const MtkAttCounts &c) {
    if (observedRemote) return o.endRemoteDeauth(now, state, reason, result, c);
    return o.endTeardown(now, state, 0, result, c);
}

// The public MtkAttRecN string: one record by age (0 = newest), or "none" when there is no such record. Fail-closed:
// a buffer too small for "none" (or for the record) returns false and writes an empty string.
static inline bool mtkAttFormatRingEntry(const MtkAttemptObserver &o, uint8_t back, char *buf, size_t cap) {
    if (!buf || cap == 0) return false;
    buf[0] = '\0';
    const MtkAttRecord *r = o.finished(back);
    if (!r) {
        size_t pos = 0;
        buf[0] = '\0';
        return mtkAttAppendLit(buf, cap, pos, "none");
    }
    return mtkAttFormatRecord(*r, buf, cap) >= 0;
}
