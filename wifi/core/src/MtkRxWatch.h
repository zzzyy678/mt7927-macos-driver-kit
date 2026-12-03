// <wtl> project: mtkwlan | file: src/MtkRxWatch.h | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// Optional detector for an associated station whose MAIN RX stops consuming descriptors during data traffic.
// The independent MCU ring must still progress. The caller provides monotonic milliseconds and host counters.
#ifndef MTK_RXWATCH_H
#define MTK_RXWATCH_H

#include <stdbool.h>
#include <stdint.h>

enum { MTK_RXW_IDLE, MTK_RXW_FROZEN, MTK_RXW_RELOAD, MTK_RXW_CAPPED, MTK_RXW_WOULD };

typedef struct {
    uint32_t freeze_ms, max_gap_ms, cap, cooldown_ms, reloads, would;
    uint64_t last_released, last_mcu, since_ms, last_tx_ms, last_action_ms;
    uint32_t last_tx;
    bool allow_reload, have_sample, watching, repeated_tx, mcu_moved, have_action;
} mtk_rxwatch;

static inline void mtk_rxwatch_init(mtk_rxwatch *w, uint32_t freeze_ms, uint32_t cap, uint32_t cooldown_ms,
                                    bool allow_reload) {
#ifdef __cplusplus
    *w = {};
#else
    *w = (mtk_rxwatch){0};
#endif
    w->freeze_ms = freeze_ms;
    w->max_gap_ms = freeze_ms > 2500 ? freeze_ms : 2500;
    w->cap = cap;
    w->cooldown_ms = cooldown_ms;
    w->allow_reload = allow_reload;
}

// Two distinct samples must show submitted data while MAIN is unchanged. Traffic well before a long idle
// period cannot justify a reload when the next application starts. A moving MCU distinguishes this signature
// from general firmware death, which the link supervisor handles separately.
static inline uint32_t mtk_rxwatch_step(mtk_rxwatch *w, uint64_t now_ms, uint64_t released, uint64_t mcu,
                                       uint32_t tx, bool eligible) {
    if (!w->freeze_ms) return MTK_RXW_IDLE;
    const bool main_moved = released != w->last_released;
    const bool mcu_moved = mcu != w->last_mcu;
    const bool submitted = tx != w->last_tx;
    const bool comparable = eligible && w->have_sample;
    w->have_sample = eligible;
    w->last_released = released;
    w->last_mcu = mcu;
    w->last_tx = tx;
    if (!comparable || main_moved) {
        w->watching = false;
        return MTK_RXW_IDLE;
    }
    // The timer calls once per ~1 s; a 1 ms setting still needs two active samples. Idle samples
    // break the window immediately. A long pause between calls also breaks continuity.
    if (!submitted || (w->watching && now_ms - w->last_tx_ms > w->max_gap_ms)) w->watching = false;
    if (!w->watching) {
        if (submitted) {
            w->watching = true;
            w->since_ms = w->last_tx_ms = now_ms;
            w->repeated_tx = false;
            w->mcu_moved = mcu_moved;
        }
        return MTK_RXW_IDLE;
    }
    if (submitted) {
        w->last_tx_ms = now_ms;
        w->repeated_tx = true;
    }
    w->mcu_moved |= mcu_moved;
    if (now_ms - w->since_ms < w->freeze_ms || !w->repeated_tx || !w->mcu_moved) return MTK_RXW_IDLE;
    if (w->have_action && now_ms - w->last_action_ms < w->cooldown_ms) return MTK_RXW_FROZEN;
    if (w->reloads >= w->cap) return MTK_RXW_CAPPED;
    w->watching = false;
    w->last_action_ms = now_ms;
    w->have_action = true;
    if (!w->allow_reload) {
        ++w->would;
        return MTK_RXW_WOULD;
    }
    ++w->reloads;
    w->have_sample = false;
    return MTK_RXW_RELOAD;
}

#endif
