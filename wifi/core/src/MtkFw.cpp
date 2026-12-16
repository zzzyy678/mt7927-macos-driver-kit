// <wtl> project: mtkwlan | file: src/MtkFw.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W2 (WFDMA rings, interrupts) and W3 (patch + RAM firmware download, N9 ready).
// Ported from Linux mt76 v6.18 (Copyright (C) 2023 MediaTek Inc., ISC):
//   mt7925/pci.c mt7925_pci_probe + mt7925_dma_init, mt792x_dma.c dma_disable/dma_enable/
//   dma_prefetch/wfsys_reset, dma.c queue reset/add_buf/kick, mt7925/pci_mcu.c mcu_init,
//   mt7925/mcu.c fill_message/parse_response, mt76_connac_mcu.c load_patch/load_ram helpers.
// Responses are taken by polling the RX MCU ring (no tasklet); the MSI handler only counts and acks.

#include "MtkWlan.hpp"

extern "C" {
extern const unsigned char mtk_fw_patch[];
extern const unsigned int mtk_fw_patch_len;
extern const char mtk_fw_patch_sha256[];
extern const unsigned char mtk_fw_ram[];
extern const unsigned int mtk_fw_ram_len;
extern const char mtk_fw_ram_sha256[];
}

namespace {
// --- registers (BAR offsets below 0x200000 are used as is, chip addresses go through the remap)
constexpr uint32_t WFDMA0                  = 0xd4000;
constexpr uint32_t WFDMA0_RST              = WFDMA0 + 0x100;
constexpr uint32_t WFDMA0_MCU2HOST_SW_INT_ENA = WFDMA0 + 0x1f4;
constexpr uint32_t WFDMA0_MT_MCU_CMD       = WFDMA0 + 0x1f0;   // mt792x_regs.h:274 MT_MCU_CMD
constexpr uint32_t WFDMA0_HOST_INT_STA     = WFDMA0 + 0x200;
constexpr uint32_t WFDMA0_HOST_INT_ENA     = WFDMA0 + 0x204;
constexpr uint32_t WFDMA0_GLO_CFG          = WFDMA0 + 0x208;
constexpr uint32_t WFDMA0_RST_DTX_PTR      = WFDMA0 + 0x20c;
constexpr uint32_t WFDMA0_RST_DRX_PTR      = WFDMA0 + 0x280;
constexpr uint32_t WFDMA0_INT_RX_PRI       = WFDMA0 + 0x298;
constexpr uint32_t WFDMA0_INT_TX_PRI       = WFDMA0 + 0x29c;
constexpr uint32_t WFDMA0_GLO_CFG_EXT0     = WFDMA0 + 0x2b0;
constexpr uint32_t WFDMA0_PRI_DLY_INT_CFG0 = WFDMA0 + 0x2f0;
constexpr uint32_t TX_RING_BASE            = WFDMA0 + 0x300;
constexpr uint32_t RX_RING_BASE            = WFDMA0 + 0x500;
constexpr uint32_t TX_RING0_EXT_CTRL       = WFDMA0 + 0x600;
constexpr uint32_t PCIE_MAC_INT_ENABLE     = 0x10188;
constexpr uint32_t PCIE_MAC_PM             = 0x10194;
constexpr uint32_t UWFDMA0_GLO_CFG_EXT1    = 0x7c0242b4;
constexpr uint32_t DMASHDL_SW_CONTROL      = 0x7c026004;
constexpr uint32_t WFDMA_DUMMY_CR          = 0x54000120;
constexpr uint32_t HW_EMI_CTL              = 0x18011100;
constexpr uint32_t WFSYS_SW_RST_B_REG      = 0x7c000140;
constexpr uint32_t CONN_ON_MISC            = 0x7c0600f0;

// MT7927 (Filogic 380 / MT6639) differences, mt792x_regs.h and mt792x_dma.c in Linux
constexpr uint32_t MT7927_CBINFRA_RGU_WF_RST  = 0x1f8600;
constexpr uint32_t MT7927_RGU_WF_RST_WF_SUBSYS = 1u << 4;
constexpr uint32_t MT7927_CBINFRA_MCU_OWN_SET = 0x1f5034;
constexpr uint32_t MT7927_ROMCODE_INDEX       = 0x0c1604;
constexpr uint32_t MT7927_MCU_IDLE_VALUE      = 0x1d1e;
constexpr uint32_t MT7927_REMAP_WF_0_54       = 0x21008;
constexpr uint32_t MT7927_SEMA_OWN_STA        = 0x40000;
constexpr uint32_t MT7927_SEMA_OWN_STA_REP    = 0x40400;
constexpr uint32_t WFDMA_EXT_CSR              = 0xd7000;
constexpr uint32_t WFDMA_PREFETCH_CTRL        = WFDMA_EXT_CSR + 0x30;
constexpr uint32_t WFDMA_PREFETCH_CFG0        = WFDMA_EXT_CSR + 0xf0;
constexpr uint32_t WFDMA_PREFETCH_CFG1        = WFDMA_EXT_CSR + 0xf4;
constexpr uint32_t WFDMA_PREFETCH_CFG2        = WFDMA_EXT_CSR + 0xf8;
constexpr uint32_t WFDMA_PREFETCH_CFG3        = WFDMA_EXT_CSR + 0xfc;
constexpr uint32_t MT7927_RX_RING4_EXT_CTRL   = WFDMA0 + 0x690;
constexpr uint32_t MT7927_RX_RING5_EXT_CTRL   = WFDMA0 + 0x694;
constexpr uint32_t MT7927_RX_RING6_EXT_CTRL   = WFDMA0 + 0x698;
constexpr uint32_t MT7927_RX_RING7_EXT_CTRL   = WFDMA0 + 0x69c;
constexpr uint32_t TX_RING15_EXT_CTRL         = WFDMA0 + 0x63c;
constexpr uint32_t TX_RING16_EXT_CTRL         = WFDMA0 + 0x640;
constexpr uint32_t GLO_ADDR_EXT_EN            = 1u << 26;
constexpr uint32_t GLO_FW_DWLD_BYPASS_DMASHDL = 1u << 9;
constexpr uint32_t GLO_CSR_LBK_RX_Q_SEL_EN    = 1u << 20;
constexpr uint32_t INT7927_RX_WM              = 1u << 14;
constexpr uint32_t INT7927_RX_DATA            = 1u << 12;
constexpr uint32_t INT7927_RX_DATA1           = 1u << 13;
constexpr uint32_t INT7927_RX_WM2             = 1u << 15;
// MT7927 RX ring ids (mt7925.h:141-146): band0 = 4, MCU/WM = 6, DATA2 = 7. DATA2 is the tx-done ring Linux calls
// MT_RXQ_MCU_WA; it owns IRQ bit 15 (MT7927_RX_DONE_INT_ENA7) and prefetch slot 0x0100.
constexpr uint16_t RXQ7927_MCU_WM = 6, RXQ7927_BAND0 = 4, RXQ7927_BAND1 = 5, RXQ7927_DATA2 = 7;

constexpr uint32_t GLO_TX_DMA_EN = 1u << 0, GLO_TX_DMA_BUSY = 1u << 1, GLO_RX_DMA_EN = 1u << 2,
                   GLO_RX_DMA_BUSY = 1u << 3, GLO_TX_WB_DDONE = 1u << 6, GLO_FIFO_DIS_CHECK = 1u << 11,
                   GLO_FIFO_LITTLE_ENDIAN = 1u << 12, GLO_RX_WB_DDONE = 1u << 13,
                   GLO_CSR_DISP_BASE_PTR_CHAIN_EN = 1u << 15, GLO_OMIT_RX_INFO_PFET2 = 1u << 21,
                   GLO_OMIT_RX_INFO = 1u << 27, GLO_OMIT_TX_INFO = 1u << 28, GLO_CLK_GAT_DIS = 1u << 30;
constexpr uint32_t GLO_DMA_SIZE_3 = 3u << 4;

// interrupt masks (mt7925/regs.h, mt792x_regs.h)
constexpr uint32_t INT_RX_DONE_WM = 1u << 0, INT_RX_DONE_DATA = 1u << 2, INT_TX_DONE_BAND0 = 1u << 4,
                   INT_TX_DONE_MCU = (1u << 25) | (1u << 27) | (1u << 26), INT_MCU_CMD = 1u << 29;
constexpr uint32_t INT_TX_DONE_ALL = INT_TX_DONE_MCU | INT_TX_DONE_BAND0 | 0x7fff0; // GENMASK(18, 4)
// MT7927 remaps RX completions into the older broad TX range. Keep the sets disjoint;
// otherwise mtkrx7=0 still enables ring 7's IRQ through the TX half of the union.
constexpr uint32_t INT7927_TX_DONE_ALL = INT_TX_DONE_ALL & ~(INT7927_RX_DATA | INT7927_RX_DATA1 | INT7927_RX_WM | INT7927_RX_WM2);
// d89: `disjoint` selects the d77 TX/RX bit-set separation at run time so the RX-stall investigation can do a
// true single-variable A/B (mtkirqdisjoint=0 restores the pre-d77 union). With rx7=1 the enabled union is the
// same either way; the difference only appears when rx7=0, where the old mask still enabled ring 7's bit15
// through the TX half even though the driver never allocated that ring.
constexpr uint32_t irqEnableMask(bool mt7927, bool rx5, bool rx7, bool disjoint) {
    const uint32_t rxMask = mt7927 ? (INT7927_RX_DATA | (rx5 ? INT7927_RX_DATA1 : 0) | INT7927_RX_WM | (rx7 ? INT7927_RX_WM2 : 0))
                                 : (INT_RX_DONE_DATA | INT_RX_DONE_WM);
    const uint32_t txMask = mt7927 ? (disjoint ? INT7927_TX_DONE_ALL : INT_TX_DONE_ALL) : INT_TX_DONE_ALL;
    return txMask | rxMask | INT_MCU_CMD;
}
// MT_MCU_CMD status bits (mt792x_regs.h:274-281). Bit 0 is the one the firmware raises after we advertise the
// matching enable in MT_MCU2HOST_SW_INT_ENA; bits 1..5 are the recovery/stop handshake.
constexpr uint32_t MCU_CMD_WAKE_RX_PCIE = 1u << 0, MCU_CMD_STOP_DMA_FW_RELOAD = 1u << 1,
                   MCU_CMD_STOP_DMA = 1u << 2, MCU_CMD_RESET_DONE = 1u << 3,
                   MCU_CMD_RECOVERY_DONE = 1u << 4, MCU_CMD_NORMAL_STATE = 1u << 5;

// descriptors (dma.h)
constexpr uint32_t DMA_CTL_SD_LEN0_SHIFT = 16, DMA_CTL_LAST_SEC0 = 1u << 30, DMA_CTL_DMA_DONE = 1u << 31;

// rings: Linux sizes are 2048/256/128/1536/512; smaller rings are enough for bring-up
constexpr uint16_t TXQ_BAND0 = 0, TXQ_MCU_WM = 15, TXQ_FWDL = 16, RXQ_MCU_WM = 0, RXQ_BAND0 = 2;

// MCU commands (mt76_connac_mcu.h)
constexpr uint8_t CMD_TARGET_ADDRESS_LEN_REQ = 0x01, CMD_FW_START_REQ = 0x02, CMD_PATCH_START_REQ = 0x05,
                  CMD_PATCH_FINISH_REQ = 0x07, CMD_PATCH_SEM_CONTROL = 0x10, CMD_FW_SCATTER = 0xee;
constexpr uint32_t PATCH_SEM_RELEASE = 0, PATCH_SEM_GET = 1;
constexpr int PATCH_IS_DL = 1, PATCH_NOT_DL_SEM_SUCCESS = 2, PATCH_REL_SEM_SUCCESS = 3;
constexpr uint32_t DL_MODE_ENCRYPT = 1u << 0, DL_MODE_RESET_SEC_IV = 1u << 3, DL_CONFIG_ENCRY_MODE_SEL = 1u << 6,
                   DL_MODE_NEED_RSP = 1u << 31;
constexpr uint8_t FW_FEATURE_SET_ENCRYPT = 1u << 0, FW_FEATURE_ENCRY_MODE = 1u << 4,
                  FW_FEATURE_OVERRIDE_ADDR = 1u << 5, FW_FEATURE_NON_DL = 1u << 6;
constexpr uint32_t FW_START_OVERRIDE = 1u << 0;
constexpr uint32_t FW_CHUNK = 4096;
constexpr uint32_t MCU_TXD_LEN = 64;   // struct mt76_connac2_mcu_txd
constexpr uint32_t MCU_RXD_SEQ = 37;   // struct mt7925_mcu_rxd: rxd[8], len, pkt_type_id, eid, seq
constexpr uint32_t MCU_RXD_STATUS = 40;

inline uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
} // namespace

// ---------------------------------------------------------------- rings

int MtkWlan::ringAlloc(MtkRing &r, bool rx, uint16_t idx, uint16_t n, uint32_t bufSize) {
    r.rx = rx;
    r.n = n;
    r.bufSize = bufSize;
    r.regs = (rx ? RX_RING_BASE : TX_RING_BASE) + idx * 0x10;
    int e = r.desc.alloc(n * 16, mapper);
    if (e) return 10 + e;
    e = r.bufs.alloc(n * bufSize, mapper);
    if (e) {
        ringFree(r);
        r.n = 0;
        return 20 + e;
    }
    ringReset(r);
    return 0;
}

// mt76_dma_queue_reset: every descriptor DMA_DONE (free), indexes to 0, base and size; also after a chip reset
void MtkWlan::ringReset(MtkRing &r) {
    if (&r == &rxData) dataRxChain.reset(); // do not join segments across device resets
    if (&r == &rxData1) data1RxChain.reset();
    for (uint16_t i = 0; i < r.n; i++)
        desc(r, i)[1] = DMA_CTL_DMA_DONE;
    r.desc.toDevice();
    rawWrite(r.regs + 8, 0);            // cpu_idx
    rawWrite(r.regs + 12, 0);           // dma_idx
    rawWrite(r.regs + 0, r.desc.iova);  // desc_base
    rawWrite(r.regs + 4, r.n);          // ring_size
    r.head = r.tail = (uint16_t)rawRead(r.regs + 12);
    if (r.rx) {
        // mt76_dma_rx_fill: hand ndesc - 1 buffers to the device
        for (uint16_t k = 0; k + 1 < r.n; k++)
            rxArm(r);
        rawWrite(r.regs + 8, r.head);
    }
}

void MtkWlan::rxArm(MtkRing &r) {
    volatile uint32_t *d = desc(r, r.head);
    d[0] = r.bufs.iova + r.head * r.bufSize;
    d[2] = 0;
    d[3] = 0;
    d[1] = r.bufSize << DMA_CTL_SD_LEN0_SHIFT;
    r.head = (r.head + 1) % r.n;
}

// Queue one buffer on a TX ring and wait until the device has fetched it (dma_idx caught up)
int MtkWlan::txSend(MtkRing &r, const void *data, uint32_t len, bool waitForFetch) {
    if (len > r.bufSize) return -1;
    uint16_t i = r.head;
    memcpy(r.bufs.va + i * r.bufSize, data, len);
    volatile uint32_t *d = desc(r, i);
    d[0] = r.bufs.iova + i * r.bufSize;
    d[2] = 0;
    d[3] = 0;
    d[1] = (len << DMA_CTL_SD_LEN0_SHIFT) | DMA_CTL_LAST_SEC0;
    r.bufs.toDevice();
    r.head = (r.head + 1) % r.n;
    rawWrite(r.regs + 8, r.head); // mt76_dma_kick_queue
    if (!waitForFetch) return 0; // Only the gate-owned, empty-ring MIB probe uses asynchronous submission.
    for (int t = 0; t < 1000; t++) {
        if (rawRead(r.regs + 12) == r.head)
            return 0;
        IODelay(100);
    }
    return -2; // device did not take it within 100 ms
}

// Next completed RX buffer (mt76_dma_dequeue), or nullptr. Caller must call rxRelease after use.
const uint8_t *MtkWlan::rxPoll(MtkRing &r, uint32_t *len) {
    ++r.pollCalls;
    r.desc.fromDevice();
    volatile uint32_t *d = desc(r, r.tail);
    uint32_t ctrl = d[1];
    if (!(ctrl & DMA_CTL_DMA_DONE)) {
        ++r.pollEmpty;
        return nullptr;
    }
    ++r.pollReady;              // observation of a ready slot, not yet a release or successful frame delivery
    *len = (ctrl >> DMA_CTL_SD_LEN0_SHIFT) & 0x3fff;
    rxCtrl = ctrl;
    const uint8_t *slotBytes = r.bufs.va + r.tail * r.bufSize;
    if (mgmtCensusUntil && !csiData(slotBytes, *len, r.bufSize)) {
        if (ioNowMs() >= mgmtCensusUntil) mgmtCensusUntil = 0;
        else {
            uint32_t expected = 0xffffffffu;
            if (*len >= 12 && *len <= r.bufSize) expected = rxFrameOffset(le32(slotBytes + 4), le32(slotBytes + 8));
            const unsigned ri = &r == &rxData ? 0 : &r == &rxMcu ? 1 : &r == &rxTxDone ? 2 : &r == &rxData1 ? 3 : 4;
            mgmtCensus.note(ri, slotBytes, *len, r.bufSize, expected, mac, tgtBssid);
        }
    }
    return slotBytes;
}

void MtkWlan::rxRelease(MtkRing &r) {
    desc(r, r.tail)[1] = 0;
    r.tail = (r.tail + 1) % r.n;
    rxArm(r);
    rawWrite(r.regs + 8, r.head);
    ++r.released;
}

// ---------------------------------------------------------------- interrupts

void MtkWlan::interruptHandler(OSObject *owner, void *, IOService *, int) {
    MtkWlan *self = OSDynamicCast(MtkWlan, owner);
    if (!self) return;
    self->irqCount++;
    // mt792x_irq_handler / tasklet: read and acknowledge (write 1 to clear) the host status
    uint32_t sta = self->rawRead(WFDMA0_HOST_INT_STA);
    self->irqLastStatus = sta;
    if (self->isMt7927 && (sta & INT7927_RX_DATA1)) __atomic_add_fetch(&self->irqRx5Count, 1u, __ATOMIC_RELAXED);
    self->irqStatusOr |= sta;
    self->rawWrite(WFDMA0_HOST_INT_STA, sta);
    if (self->isMt7927 && (sta & 0xf000u)) self->rxFlight.interrupt(sta);
    // issue112 d46: the firmware signals through MT_MCU_CMD and waits to be answered. Linux answers it in the same
    // tasklet (mt792x_dma.c:48-57: read MT_MCU_CMD, write it back, and if WAKE_RX_PCIE re-arm the RX data interrupt).
    // We advertised WAKE_RX_PCIE at ring enable but never read the register, so a firmware that parks RX waiting for
    // the handshake would never be released. Answer it unconditionally; the bits we see are published so the next
    // boot can tell whether the chip ever asked.
    if (sta & INT_MCU_CMD) {
        uint32_t mcu = self->rawRead(WFDMA0_MT_MCU_CMD);
        if (self->isMt7927 && (mcu & 4) && !self->serFirst.ready() &&
            self->serFirst.observe(ioNowMs(),sta,mcu)) {
            const auto &stop=self->serFirst.first;
            self->sampleSerFault(MtkSerFault::Stop,stop.valid,stop.context.owner,stop.context.grant);
        }
        self->rawWrite(WFDMA0_MT_MCU_CMD, mcu);              // write back = acknowledge
        self->irqMcuCmdCount++;
        self->irqMcuCmdOr |= mcu;
        if (mcu & MCU_CMD_WAKE_RX_PCIE) {
            self->irqWakeRxCount++;
            // Linux re-enables the RX data interrupt here; ours stays enabled from ring enable, so re-asserting the
            // current mask is a no-op unless something cleared it (chipRecover writes 0 before tearing rings down).
            uint32_t dataBit = self->isMt7927 ? INT7927_RX_DATA : INT_RX_DONE_DATA;
            uint32_t ena = self->rawRead(WFDMA0_HOST_INT_ENA);
            if (self->isMt7927 && self->rxData1On && self->rxData1.bufs.va) dataBit |= INT7927_RX_DATA1;
            if ((ena & dataBit) != dataBit) self->rawWrite(WFDMA0_HOST_INT_ENA, ena | dataBit);
        }
    }
}

void MtkWlan::setupInterrupt() {
    int msi = -1;
    for (int i = 0; i < 8; i++) {
        int type = 0;
        if (pci->getInterruptType(i, &type) != kIOReturnSuccess) break;
        if (type & kIOInterruptTypePCIMessaged) { msi = i; break; }
    }
    setNum("MtkW2MsiIndex", (uint32_t)msi);
    if (msi < 0) return;
    IOReturn r = pci->registerInterrupt(msi, this, &MtkWlan::interruptHandler, nullptr);
    setNum("MtkW2IrqRegister", (uint32_t)r);
    if (r == kIOReturnSuccess) {
        pci->enableInterrupt(msi);
        irqIndex = msi;
    }
}

// ---------------------------------------------------------------- MCU messages

uint8_t MtkWlan::nextSeq() {
    // mcuSeq also visits 0, so a full turn requires 16 steps.
    for (unsigned n = 0; n < 16; ++n) {
        const uint8_t seq = ++mcuSeq & 0xf;
        if (seq && !sixLmacDiag.reserved(seq) && !sixCnm.reserved(seq) && !bandIdle.reservedSequence(seq) &&
            !fwLogBase.reserved(seq) && !fwLogConfig.reserved(seq) && !sramWindow.reserved(seq) &&
            !csi.reserved(seq) && !ipi.reserved(seq))
            return seq;
    }
    return 0; // all 15 sequences reserved: fail closed, never spin
}

// mt7925_mcu_fill_message for a legacy (non-UNI) command, sent on TX ring 15, then the reply
// matched by sequence number on RX ring 0 (mt7925_mcu_parse_response). Returns the status byte
// for PATCH_SEM_CONTROL / PATCH_FINISH_REQ, 0 for others, negative on failure.
int MtkWlan::mcuCmd(uint8_t cid, const void *payload, uint32_t plen) {
    uint8_t msg[MCU_TXD_LEN + 64] = {};
    if (plen > 64) return -10;
    uint8_t seq = nextSeq();
    uint32_t total = MCU_TXD_LEN + plen;
    uint32_t txd0 = (total & 0xffff) | (2u << 23) | (0x20u << 25); // TX_BYTES, PKT_FMT CMD, Q_IDX MCU_PORT_RX_Q0
    uint32_t txd1 = 1u << 14;                                        // HDR_FORMAT CMD (connac3 bits 15:14)
    OSWriteLittleInt32(msg, 0, txd0);
    OSWriteLittleInt32(msg, 4, txd1);
    OSWriteLittleInt16(msg, 32, (uint16_t)(total - 32)); // len: everything after txd[8]
    OSWriteLittleInt16(msg, 34, 0x8000);                 // pq_id: MCU_PQ_ID(MT_TX_PORT_IDX_MCU, RX_Q0)
    msg[36] = cid;
    msg[37] = 0xa0;                                      // MCU_PKT_ID
    msg[38] = 3;                                         // set_query MCU_Q_NA
    msg[39] = seq;
    msg[41] = 0;                                         // ext_cid
    msg[42] = 0;                                         // s2d_index MCU_S2D_H2N
    memcpy(msg + MCU_TXD_LEN, payload, plen);
    if (txSend(txMcu, msg, total) < 0) return -11;
    return mcuWait(cid, seq);
}

// d293: legacy MCU QUERY form (set_query = MCU_Q_QUERY) for CE commands such as REG_READ (0xC0).
int MtkWlan::mcuQuery(uint8_t cid, const void *payload, uint32_t plen) {
    uint8_t msg[MCU_TXD_LEN + 64] = {};
    if (plen > 64) return -10;
    uint8_t seq = nextSeq();
    uint32_t total = MCU_TXD_LEN + plen;
    OSWriteLittleInt32(msg, 0, (total & 0xffff) | (2u << 23) | (0x20u << 25));
    OSWriteLittleInt32(msg, 4, 1u << 14);
    OSWriteLittleInt16(msg, 32, (uint16_t)(total - 32));
    OSWriteLittleInt16(msg, 34, 0x8000);
    msg[36] = cid;
    msg[37] = 0xa0;
    msg[38] = 0;                                         // MCU_Q_QUERY
    msg[39] = seq;
    msg[41] = 0;
    msg[42] = 0;
    memcpy(msg + MCU_TXD_LEN, payload, plen);
    if (txSend(txMcu, msg, total) < 0) return -11;
    return mcuWait(cid, seq);
}

// d302: MCU register-write command. Windows' AsicConnac3xPostFwDownloadInit writes MDP_DCR0 through
// `cid 0xC0 / ext_cid 0xED / len 8 {addr, val}` (0x1401c97b1), not through BAR MMIO; our MMIO write of
// 0x3C200 never took effect (readback stayed 0x000BC200), which is consistent with the MCU-space register
// needing this path. set_query = MCU_Q_SET and ext_cid_ack = 1, as mt76_connac2_mcu_txd requires for ext_cid.
// d304: MCU CE command with ext_cid, waiting for the reply (the shape Windows uses for FWLOG and CHIP_CONFIG).
int MtkWlan::mcuExtCmd(uint8_t cid, uint8_t extCid, const void *payload, uint32_t plen) {
    uint8_t msg[MCU_TXD_LEN + 128] = {};      // d317: 76-byte CHANNEL_SWITCH is a legitimate ext payload
    if (plen > 128) return -10;
    uint8_t seq = nextSeq();
    uint32_t total = MCU_TXD_LEN + plen;
    OSWriteLittleInt32(msg, 0, (total & 0xffff) | (2u << 23) | (0x20u << 25));
    OSWriteLittleInt32(msg, 4, 1u << 14);
    OSWriteLittleInt16(msg, 32, (uint16_t)(total - 32));
    OSWriteLittleInt16(msg, 34, 0x8000);
    msg[36] = cid;
    msg[37] = 0xa0;
    msg[38] = 1;                                         // MCU_Q_SET
    msg[39] = seq;
    msg[41] = extCid;
    msg[42] = 0;
    msg[43] = 1;                                         // ext_cid_ack
    if (plen) memcpy(msg + MCU_TXD_LEN, payload, plen);
    if (txSend(txMcu, msg, total) < 0) return -11;
    return mcuWait(cid, seq);
}

int MtkWlan::mcuRegWrite(uint32_t addr, uint32_t val) {
    uint8_t msg[MCU_TXD_LEN + 8] = {};
    uint8_t seq = nextSeq();
    uint32_t total = MCU_TXD_LEN + 8;
    OSWriteLittleInt32(msg, 0, (total & 0xffff) | (2u << 23) | (0x20u << 25));
    OSWriteLittleInt32(msg, 4, 1u << 14);
    OSWriteLittleInt16(msg, 32, (uint16_t)(total - 32));
    OSWriteLittleInt16(msg, 34, 0x8000);
    // mt76: MCU_CE_CMD(REG_WRITE) = BIT(18) | 0xc0 -> cid 0xc0, ext_cid 0, set_query MCU_Q_SET,
    // ext_cid_ack 0, and wait_resp = false (there is no reply), which is why the first attempt timed out.
    msg[36] = 0xc0;                                      // MCU_CE_CMD_REG_WRITE
    msg[37] = 0xa0;                                      // MCU_PKT_ID
    msg[38] = 1;                                         // set_query MCU_Q_SET
    msg[39] = seq;
    msg[41] = 0;                                         // ext_cid 0
    msg[42] = 0;                                         // s2d_index MCU_S2D_H2N
    msg[43] = 0;                                         // ext_cid_ack 0
    OSWriteLittleInt32(msg, MCU_TXD_LEN, addr);
    OSWriteLittleInt32(msg, MCU_TXD_LEN + 4, val);
    if (txSend(txMcu, msg, total) < 0) return -11;
    return 0;                                            // fire and forget as mt76_mcu_send_msg(..., false)
}

int MtkWlan::mcuWait(uint8_t cid, uint8_t seq) {
    for (int t = 0; t < 3000; t++) {       // mdev->mcu.timeout = 3 * HZ
        uint32_t len = 0;
        const uint8_t *p = rxPoll(rxMcu, &len);
        if (!p) { IOSleep(1); continue; }
        rxEvents++;
        if (handleCsiEvent(p, len, rxMcu.bufSize, MtkDispatchTrace::MCU) ||
            handleIpiEvent(p, len, rxMcu.bufSize, MtkDispatchTrace::MCU)) {
            rxRelease(rxMcu);
            continue;
        }
        if (sramWindow.owns(p, len, rxMcu.bufSize)) {
            noteSramWindow(p, len, rxMcu.bufSize, MtkDispatchTrace::MCU);
            rxRelease(rxMcu);
            continue;
        }
        if (isMt7927 && bandIdle.owns(p,len,rxMcu.bufSize)) {
            noteBandIdle(p,len,MtkDispatchTrace::MCU);
            rxRelease(rxMcu);
            continue;
        }
        if (isMt7927 && MtkHomeNoise::event(p,len,rxMcu.bufSize)) {
            noteNoise(p,len,MtkDispatchTrace::MCU);
            rxRelease(rxMcu);
            continue;
        }
        if (isMt7927 && MtkLmacMib::payloadOrAck(p, len, rxMcu.bufSize)) {
            noteLmacReply(p, len, MtkDispatchTrace::MCU);
            rxRelease(rxMcu);
            continue;
        }
        bool match = len > MCU_RXD_STATUS && p[MCU_RXD_SEQ] == seq;
        int status = (len > MCU_RXD_STATUS) ? p[MCU_RXD_STATUS] : -1;
        rxRelease(rxMcu);
        if (!match) { rxUnmatched++; continue; }
        if (cid == CMD_PATCH_SEM_CONTROL || cid == CMD_PATCH_FINISH_REQ)
            return status;
        return 0;
    }
    return -12; // timeout
}

// FW_SCATTER: raw data, no header, TX ring 16, chunks of 4096; uses a sequence number but no reply
int MtkWlan::sendScatter(const uint8_t *data, uint32_t len) {
    while (len) {
        uint32_t cur = len < FW_CHUNK ? len : FW_CHUNK;
        (void)nextSeq();
        if (txSend(txFwdl, data, cur) < 0) return -1;
        data += cur;
        len -= cur;
        fwBytes += cur;
    }
    return 0;
}

int MtkWlan::initDownload(uint32_t addr, uint32_t len, uint32_t mode) {
    uint8_t req[12];
    OSWriteLittleInt32(req, 0, addr);
    OSWriteLittleInt32(req, 4, len);
    OSWriteLittleInt32(req, 8, mode);
    // mt76_connac_mcu_init_download: patch addresses use PATCH_START_REQ on mt7925
    uint8_t cid = (addr == 0x900000 || addr == 0xe0002800) ? CMD_PATCH_START_REQ : CMD_TARGET_ADDRESS_LEN_REQ;
    int rc = mcuCmd(cid, req, sizeof(req));
    if (rc) { IOSleep(200); rc = mcuCmd(cid, req, sizeof(req)); }   // d275: the cold ROM may miss the first one
    return rc;
}

int MtkWlan::patchSem(bool get) {
    uint8_t req[4];
    OSWriteLittleInt32(req, 0, get ? PATCH_SEM_GET : PATCH_SEM_RELEASE);
    return mcuCmd(CMD_PATCH_SEM_CONTROL, req, sizeof(req));
}

// d277/d278 (fwdl-squad): Linux's "MCU ready before ROM patch download" gate. The CONN power state
// machine starts at FW_STATE_INITIAL after a cold boot and the ROM gates every download command on
// FW_STATE==FW_DOWNLOAD(1); semaphore bookkeeping is answered unconditionally, which is why SEM worked
// while PATCH_START stayed silent. Fire NIC_POWER_CTRL (no reply expected) and wait for the state,
// kicking it repeatedly because the cold ROM's state machine sputters.
void MtkWlan::fwDownGate() {
    uint8_t msg[MCU_TXD_LEN + 4] = {};
    uint32_t total = MCU_TXD_LEN + 4;
    OSWriteLittleInt32(msg, 0, (total & 0xffff) | (2u << 23) | (0x20u << 25));
    OSWriteLittleInt32(msg, 4, 1u << 14);
    OSWriteLittleInt16(msg, 32, (uint16_t)(total - 32));
    OSWriteLittleInt16(msg, 34, 0x8000);
    msg[36] = 0x04;                      // CMD_NIC_POWER_CTRL
    msg[37] = 0xa0;
    msg[38] = 3;
    msg[40] = 0;
    msg[41] = 0;
    msg[42] = 0;
    msg[MCU_TXD_LEN] = 1;                // power_mode = 1
    for (int k = 0; k < 10; k++) {
        msg[39] = nextSeq();
        txSend(txMcu, msg, total);
        if (pollMsec(CONN_ON_MISC, 7, 1, 200, 1)) break;
    }
    setNum("MtkW3FwState", rr(CONN_ON_MISC) & 7);
}

// mt76_connac2_load_patch
int MtkWlan::loadPatch() {
    fwDownGate();   // d277/d278: FW_STATE must read FW_DOWNLOAD(1) before any download command
    const uint8_t *fw = mtk_fw_patch;
    int sem = patchSem(true);
    setNum("MtkW3PatchSemGet", (uint32_t)sem);
    if (sem == PATCH_IS_DL) return 0;
    if (sem != PATCH_NOT_DL_SEM_SUCCESS) return -1;

    uint32_t nRegion = be32(fw + 44);        // hdr->desc.n_region (desc at 32, n_region at +12)
    setNum("MtkW3PatchSections", nRegion);
    int ret = 0;
    for (uint32_t i = 0; i < nRegion && !ret; i++) {
        const uint8_t *sec = fw + 96 + i * 64;  // sizeof(patch_hdr) = 96, sizeof(patch_sec) = 64
        if ((be32(sec) & 0xffff) != 0x2) { ret = -2; break; }   // PATCH_SEC_TYPE_INFO
        uint32_t offs = be32(sec + 4), addr = be32(sec + 12), len = be32(sec + 16), info = be32(sec + 20);
        uint32_t mode = DL_MODE_NEED_RSP;     // mt76_connac2_get_data_mode
        if (info != 0xffffffff) {
            uint32_t enc = info >> 24;
            if (enc == 1) mode |= DL_MODE_ENCRYPT | (((info & 0xff) << 1) & 0x6) | DL_MODE_RESET_SEC_IV;
            else if (enc == 2) mode |= DL_MODE_ENCRYPT | DL_CONFIG_ENCRY_MODE_SEL | DL_MODE_RESET_SEC_IV;
        }
        if (offs + len > mtk_fw_patch_len) { ret = -3; break; }
        if ((rr(CONN_ON_MISC) & 7) != 1) fwDownGate();   // d278: a section dropped the state, kick again
        int r = initDownload(addr, len, mode);
        setNum(i ? "MtkW3PatchInit1" : "MtkW3PatchInit0", (uint32_t)r);
        if (r) { ret = -4; break; }
        if (sendScatter(fw + offs, len)) { ret = -5; break; }
    }
    if (!ret) {
        uint8_t req[4] = {0};               // check_crc = 0
        int st = mcuCmd(CMD_PATCH_FINISH_REQ, req, sizeof(req));
        setNum("MtkW3PatchFinish", (uint32_t)st);
        if (st) ret = -6;
    }
    int rel = patchSem(false);
    setNum("MtkW3PatchSemRelease", (uint32_t)rel);
    if (rel != PATCH_REL_SEM_SUCCESS && !ret) ret = -7;
    return ret;
}

// mt76_connac2_load_ram + mt76_connac_mcu_send_ram_firmware (WM only, no WA on mt7925)
int MtkWlan::loadRam() {
    const uint8_t *fw = mtk_fw_ram;
    const uint32_t trailerLen = 36, regionLen = 40;   // sizeof fw_trailer / fw_region (checked against the blob)
    const uint8_t *hdr = fw + mtk_fw_ram_len - trailerLen;
    uint32_t nRegion = hdr[2];
    setNum("MtkW3RamRegions", nRegion);
    char ver[32] = {};
    memcpy(ver, hdr + 7, 10);
    ver[10] = '-';
    memcpy(ver + 11, hdr + 17, 15);
    setProperty("MtkFwVersion", ver);

    uint32_t offset = 0, override = 0;
    for (uint32_t i = 0; i < nRegion; i++) {
        const uint8_t *reg = hdr - (nRegion - i) * regionLen;
        uint32_t addr = le32(reg + 16), len = le32(reg + 20);
        uint8_t feature = reg[24];
        if (!(feature & FW_FEATURE_NON_DL)) {
            if (feature & FW_FEATURE_OVERRIDE_ADDR) override = addr;
            uint32_t mode = DL_MODE_NEED_RSP | (((feature >> 1) & 3) << 1);   // mt76_connac_mcu_gen_dl_mode
            if (feature & FW_FEATURE_SET_ENCRYPT) mode |= DL_MODE_ENCRYPT | DL_MODE_RESET_SEC_IV;
            if (feature & FW_FEATURE_ENCRY_MODE) mode |= DL_CONFIG_ENCRY_MODE_SEL;
            if (offset + len > mtk_fw_ram_len) return -1;
            int ir = initDownload(addr, len, mode);
            if (ir) { IOSleep(200); ir = initDownload(addr, len, mode); }   // d276: cold ROM retry
            if (ir) return -2;
            if (sendScatter(fw + offset, len)) return -3;
        }
        offset += len;
    }
    uint8_t req[8];
    OSWriteLittleInt32(req, 0, override ? FW_START_OVERRIDE : 0);   // option
    OSWriteLittleInt32(req, 4, override);                           // addr
    int st = mcuCmd(CMD_FW_START_REQ, req, sizeof(req));
    setNum("MtkW3FwStart", (uint32_t)st);
    return st ? -4 : 0;
}

// ---------------------------------------------------------------- W2 + W3 sequence

// W2 + W3 on a chip we own: WFSYS reset, WFDMA rings (allocated once, reset on later calls), firmware, N9 ready.
// Runs at attach and again from the attach recovery and the link supervisor (reload).
int MtkWlan::hwStart() {
    int s3off = 0;
    // rest of mt7925_pci_probe after drv_own
    rmw(HW_EMI_CTL, 1u << 1, 1u << 1);                         // SLPPROT_EN

    // mt792x_wfsys_reset: drop the firmware Windows left running
    bool rstDone;
    if (isMt7927) {
        // mt7927_wfsys_reset (mt792x_dma.c): semaphore status read through the PCIE2AP remap, then the RGU reset
        auto semaRead = [&](uint32_t addr) {
            uint32_t remap = rr(MT7927_REMAP_WF_0_54);
            rawWrite(MT7927_REMAP_WF_0_54, (remap & ~0xffffu) | 0x1807u);
            IODelay(20);
            (void)rr(addr);
            rawWrite(MT7927_REMAP_WF_0_54, remap);
            IODelay(20);
        };
        semaRead(MT7927_SEMA_OWN_STA);
        rmw(MT7927_CBINFRA_RGU_WF_RST, MT7927_RGU_WF_RST_WF_SUBSYS, MT7927_RGU_WF_RST_WF_SUBSYS);
        IOSleep(2);
        rmw(MT7927_CBINFRA_RGU_WF_RST, MT7927_RGU_WF_RST_WF_SUBSYS, 0);
        IOSleep(7);
        rawWrite(MT7927_CBINFRA_MCU_OWN_SET, 1u);
        rstDone = pollMsec(MT7927_ROMCODE_INDEX, 0xffff, MT7927_MCU_IDLE_VALUE, 200, 5);
        setNum("MtkW2RomcodeIndex", rr(MT7927_ROMCODE_INDEX), 16);
        if (rstDone) semaRead(MT7927_SEMA_OWN_STA_REP);
    } else {
        rmw(WFSYS_SW_RST_B_REG, 1u << 0, 0);
        IOSleep(50);
        rmw(WFSYS_SW_RST_B_REG, 1u << 0, 1u << 0);
        rstDone = pollMsec(WFSYS_SW_RST_B_REG, 1u << 4, 1u << 4, 500, 10);
    }
    setNum("MtkW2ConnOnMiscAfterReset", rr(CONN_ON_MISC));
    if (!rstDone) { step(isMt7927 ? "W2 fail: mt7927 wfsys reset" : "W2 fail: wfsys reset"); return -1; }

    rawWrite(WFDMA0_HOST_INT_ENA, 0);
    rawWrite(PCIE_MAC_INT_ENABLE, 0xff);
    if (irqIndex < 0) setupInterrupt();

    // mt7925_dma_init -> mt792x_dma_disable(force)
    rawWrite(WFDMA0_GLO_CFG, rawRead(WFDMA0_GLO_CFG) & ~(GLO_TX_DMA_EN | GLO_RX_DMA_EN |
             GLO_CSR_DISP_BASE_PTR_CHAIN_EN | GLO_OMIT_TX_INFO | GLO_OMIT_RX_INFO | GLO_OMIT_RX_INFO_PFET2));
    if (!pollMsec(WFDMA0_GLO_CFG, GLO_TX_DMA_BUSY | GLO_RX_DMA_BUSY, 0, 100, 1)) {
        step("W2 fail: WFDMA still busy");
        return -2;
    }
    rawWrite(WFDMA0_GLO_CFG_EXT0, rawRead(WFDMA0_GLO_CFG_EXT0) & ~(1u << 6));   // DMASHDL off
    // d296 (Windows evidence 2026-11-21): a working Windows MT6639 has DMASHDL_SW_CONTROL == 0, i.e. it never
    // sets the bypass bit; Linux mt792x_dma.c:470 sets MT_DMASHDL_DMASHDL_BYPASS unconditionally and Linux is
    // exactly the platform that wedges (#112). Default is now Windows parity (no bypass); mtkdmasbypass=1
    // restores the old Linux-style write for A/B.
    if (dmasBypass) rmw(DMASHDL_SW_CONTROL, 1u << 28, 1u << 28);                  // DMASHDL bypass (Linux style)
    rawWrite(WFDMA0_RST, rawRead(WFDMA0_RST) & ~((1u << 5) | (1u << 4)));
    rawWrite(WFDMA0_RST, rawRead(WFDMA0_RST) | (1u << 5) | (1u << 4));

    // d285 (win-linux-tx-diff S3): the Windows XmitStartTxRx writes WFDMA 0xd42f0 = 0xC014 right after the
    // ring init and before enabling TX/RX; the Linux mt7927 path has no such write. Register semantics are
    // unconfirmed, so this A/B is gated by mtks3w=0.
    if (!PE_parse_boot_argn("mtks3off", &s3off, sizeof(s3off)) || !s3off) {
        rawWrite(0xd42f0u, 0xc014u);
        setNum("MtkS3W", 1);
    }

    // rings
    int e;
    const uint16_t rxMcuIdx  = isMt7927 ? RXQ7927_MCU_WM : RXQ_MCU_WM;
    const uint16_t rxDataIdx = isMt7927 ? RXQ7927_BAND0  : RXQ_BAND0;
    auto ring = [&](MtkRing &r, bool rx, uint16_t idx, uint16_t n, uint32_t size) {
        if (r.desc.va) { ringReset(r); return 0; }
        return ringAlloc(r, rx, idx, n, size);
    };
    if ((e = ring(txData, false, TXQ_BAND0, MTK_TX_RING_SLOTS, 2048)))  { setNum("MtkW2RingFail", 100 + e); step("W2 fail: ring alloc"); return -3; }
    bzero(&heTxRefs, sizeof(heTxRefs));  // new data ring, prior token generations are gone
    rawWrite(TX_RING0_EXT_CTRL, 0x4);
    if ((e = ring(txMcu, false, TXQ_MCU_WM, 32, 2048)))  { setNum("MtkW2RingFail", 200 + e); step("W2 fail: ring alloc"); return -3; }
    if ((e = ring(txFwdl, false, TXQ_FWDL, 32, 4096)))   { setNum("MtkW2RingFail", 300 + e); step("W2 fail: ring alloc"); return -3; }
    // d340: match the upstream ring sizes. Linux mt7925 uses MT7925_RX_RING_SIZE 1536 data buffers and
    // MT7925_RX_MCU_RING_SIZE 512 MCU buffers (mt7925/mt7925.h:16-17, mt7925/pci.c:329-333); this port had 512
    // and 128. The wide-context experiments die with "firmware unresponsive" a few seconds after the RF goes
    // 80 MHz, and a 4x RX rate on a 3x-short ring is exactly a way to stall the firmware on buffer starvation.
    if ((e = ring(rxMcu, true, rxMcuIdx, 512, 2048)))   { setNum("MtkW2RingFail", 400 + e); step("W2 fail: ring alloc"); return -3; }
    if ((e = ring(rxData, true, rxDataIdx, 1536, 2048)))  { setNum("MtkW2RingFail", 500 + e); step("W2 fail: ring alloc"); return -3; }
    // MT6639 gen4m mt6639SetRxRingHwAddr maps the second data path to hardware RX5.
    const bool enableRx5 = isMt7927 && rxData1On;
    if (enableRx5 && (e = ring(rxData1, true, RXQ7927_BAND1, 1536, 2048))) {
        setNum("MtkW2RingFail", 700 + e);
        step("W2 fail: RX5 ring alloc");
        return -3;
    }
    setNum("MtkRx5On", enableRx5);
    // 0.13.2d31 (BUG2): ring 7 on MT7927 (RXQ_DATA2, Linux MT_RXQ_MCU_WA, "for tx done", mt7925/mt7925.h:145). Linux
    // allocates it in mt7927_dma_init (mt7925_pci.c:259-268: qid MT7927_RXQ_DATA2, MT7925_RX_MCU_RING_SIZE=512,
    // MT_RX_BUF_SIZE, MT_RX_DATA_RING_BASE), prefetches it (mt792x_dma.c:182) and enables its IRQ (wm2_complete_mask =
    // MT7927_RX_DONE_INT_ENA7, mt7925_pci.c:310). We did the prefetch and the IRQ but never gave the ring a descriptor
    // base, so the WFDMA had no legal place to put those events. Allocate it, arm 511 buffers like any RX ring, and
    // drain it in pollRx (MtkScan.cpp); the ring size is Linux's 512 rather than our usual 128 because this is the one
    // ring we had never sized before and there is no reason to guess smaller.
    if (isMt7927 && rxTxDoneOn && (e = ring(rxTxDone, true, RXQ7927_DATA2, 512, 2048))) {
        setNum("MtkW2RingFail", (uint32_t)(600 + e));
        step("W2 fail: ring alloc");
        return -3;
    }
    setNum("MtkW2RxDoneIova", (isMt7927 && rxTxDoneOn) ? rxTxDone.desc.iova : 0, 64);
    setNum("MtkW2RxMcuIova", rxMcu.desc.iova);
    setNum("MtkW2RxMcuPhys", rxMcu.desc.phys, 64);   // equal to the iova: no VT-d translation

    // mt792x_dma_enable (mt7925 branch of mt792x_dma_prefetch)
    auto pf = [](uint32_t base, uint32_t depth) { return (base << 16) | depth; };
    if (isMt7927) {
        // mt7927_dma_prefetch_setup (mt792x_dma.c)
        rawWrite(WFDMA_PREFETCH_CTRL, rr(WFDMA_PREFETCH_CTRL));
        rawWrite(WFDMA_PREFETCH_CFG0, 0x660077);
        rawWrite(WFDMA_PREFETCH_CFG1, 0x1100);
        rawWrite(WFDMA_PREFETCH_CFG2, 0x30004f);
        rawWrite(WFDMA_PREFETCH_CFG3, 0x542200);
        rawWrite(MT7927_RX_RING4_EXT_CTRL, pf(0x0000, 0x8));
        // Each RX data/WM ring occupies eight 16-byte prefetch units. Move the following
        // slots together, preserving the baseline TX depths. The control keeps the old layout.
        const uint32_t extra = enableRx5 ? 0x80 : 0;
        if (enableRx5) rawWrite(MT7927_RX_RING5_EXT_CTRL, pf(0x0080, 0x8));
        rawWrite(MT7927_RX_RING6_EXT_CTRL, pf(0x0080 + extra, 0x8));
        // ring 7's prefetch slot: only when the ring exists (mtkrx7=0 = the "no QA ring at all" control, so the
        // prefetcher is not pointed at a ring the driver never armed)
        rawWrite(MT7927_RX_RING7_EXT_CTRL, rxTxDoneOn ? pf(0x0100 + extra, 0x4) : 0);
        rawWrite(TX_RING16_EXT_CTRL, pf(0x0140 + extra, 0x4));
        rawWrite(TX_RING15_EXT_CTRL, pf(0x0180 + extra, 0x10));
        rawWrite(TX_RING0_EXT_CTRL, pf(0x0280 + extra, 0x4));
    } else {
        rawWrite(WFDMA0 + 0x680, pf(0x0000, 0x4));
        rawWrite(WFDMA0 + 0x684, pf(0x0040, 0x4));
        rawWrite(WFDMA0 + 0x688, pf(0x0080, 0x4));
        rawWrite(WFDMA0 + 0x68c, pf(0x00c0, 0x4));
        rawWrite(WFDMA0 + 0x600, pf(0x0100, 0x10));
        rawWrite(WFDMA0 + 0x604, pf(0x0200, 0x10));
        rawWrite(WFDMA0 + 0x608, pf(0x0300, 0x10));
        rawWrite(WFDMA0 + 0x60c, pf(0x0400, 0x10));
        rawWrite(WFDMA0 + 0x63c, pf(0x0500, 0x4));
        rawWrite(WFDMA0 + 0x640, pf(0x0540, 0x4));
    }
    rawWrite(WFDMA0_RST_DTX_PTR, ~0u);
    rawWrite(WFDMA0_RST_DRX_PTR, ~0u);
    // The firmware has stopped and both hardware ring indices have been reset.
    // Old TX_FREE events can no longer arrive; drop references to that ring.
    bzero(&heTxRefs, sizeof(heTxRefs));
    gatewayEcho.ringReset(ioNowMs());
    saeM4 = MtkSaeM4Tx{};
    rawWrite(WFDMA0_PRI_DLY_INT_CFG0, 0);
    rawWrite(WFDMA0_GLO_CFG, rawRead(WFDMA0_GLO_CFG) | GLO_TX_WB_DDONE | GLO_FIFO_LITTLE_ENDIAN |
             GLO_CLK_GAT_DIS | GLO_OMIT_TX_INFO | GLO_DMA_SIZE_3 | GLO_FIFO_DIS_CHECK | GLO_RX_WB_DDONE |
             GLO_CSR_DISP_BASE_PTR_CHAIN_EN | GLO_OMIT_RX_INFO_PFET2);
    rawWrite(WFDMA0_GLO_CFG, rawRead(WFDMA0_GLO_CFG) | GLO_TX_DMA_EN | GLO_RX_DMA_EN);
    if (isMt7927) {
        // mt7927_wfdma_setup (mt792x_dma.c)
        rmw(WFDMA0_GLO_CFG, GLO_ADDR_EXT_EN | GLO_FW_DWLD_BYPASS_DMASHDL,
            GLO_ADDR_EXT_EN | GLO_FW_DWLD_BYPASS_DMASHDL);
        rmw(WFDMA0_GLO_CFG, GLO_CSR_LBK_RX_Q_SEL_EN, 0);
    }
    rmw(UWFDMA0_GLO_CFG_EXT1, 1u << 28, 1u << 28);
    rawWrite(WFDMA0_INT_RX_PRI, rawRead(WFDMA0_INT_RX_PRI) | 0x0f00);
    rawWrite(WFDMA0_INT_TX_PRI, rawRead(WFDMA0_INT_TX_PRI) | 0x7f00);
    rmw(WFDMA_DUMMY_CR, 1u << 1, 1u << 1);                                       // NEED_REINIT
    // RX4/6/7 use bits 12/14/15 on MT7927, not TX completions. The disjoint TX mask prevents
    // mtkrx7=0 from accidentally re-enabling bit15. This repairs the experiment's IRQ isolation;
    // it does NOT establish that disabling an FW TX-done queue is safe or cure the initial stall.
    rawWrite(WFDMA0_HOST_INT_ENA, irqEnableMask(isMt7927, enableRx5, rxTxDoneOn, irqDisjointOn));
    // d46 A/B control: mtknoawakerx=1 leaves the WAKE_RX_PCIE advertisement clear, the one variable issue112 candidate
    // 2 changes. Everything else in the ring setup stays identical so the two boots differ in that bit alone.
    if (fNoWakeRx) {
        rmw(WFDMA0_MCU2HOST_SW_INT_ENA, 1u << 0, 0);
        rawWrite(WFDMA0_MT_MCU_CMD, 0xffffffff);                 // drop anything the firmware left pending
    } else {
        rawWrite(WFDMA0_MCU2HOST_SW_INT_ENA, rawRead(WFDMA0_MCU2HOST_SW_INT_ENA) | 1u << 0);
    }
    setNum("MtkWakeRxAdvertised", fNoWakeRx ? 0 : 1);
    setNum("MtkW2GloCfg", rawRead(WFDMA0_GLO_CFG));
    step("W2 pass: WFDMA rings up");

    // mt7925e_mcu_init
    int fw = fwOwn(), drv = drvOwn();
    setNum("MtkW3FwOwnTries", (uint32_t)fw);
    setNum("MtkW3DrvOwnTries", (uint32_t)drv);
    if (drv < 0) { step("W3 fail: drv_own before firmware"); return -4; }
    rmw(PCIE_MAC_PM, 1u << 8, 1u << 8);                                           // L0S_DIS

    setProperty("MtkFwPatchSha256", mtk_fw_patch_sha256);
    setProperty("MtkFwRamSha256", mtk_fw_ram_sha256);
    int p = loadPatch();
    setNum("MtkW3PatchResult", (uint32_t)p);
    if (p) { step("W3 fail: patch download"); return -5; }
    step("W3 patch done");
    int r = loadRam();
    setNum("MtkW3RamResult", (uint32_t)r);
    if (r) { step("W3 fail: RAM download"); return -6; }

    bool ready = pollMsec(CONN_ON_MISC, 3, 3, 2000, 30);   // d276: cold ROM needs longer for FW_N9_RDY
    setNum("MtkConnOnMisc", rr(CONN_ON_MISC));
    setNum("MtkW3FwBytes", fwBytes);
    setNum("MtkIrqCount", irqCount);
    setNum("MtkIrqLastStatus", irqLastStatus);
    setNum("MtkRxEvents", rxEvents);
    setNum("MtkRxUnmatched", rxUnmatched);
    if (!ready) { step("W3 fail: N9 not ready after FW_START"); return -7; }
    // A confirmed FW_START begins a new command-timeout streak, including attach retries and live reloads.
    uniCmdTimeouts = 0;
    fwDead = false;
    step("W3 pass: firmware running (N9 ready)");
    return 0;
}

int MtkWlan::bringUp() {
    int rc = hwStart();
    // I-081: a warm restart can leave the chip running the old firmware with its DMA pointing at freed memory, and the
    // patch download then fails. One more WFSYS reset and a second try, then a function level reset and a third.
    if (rc && rc != -3) {
        attachRecover++;
        setNum("MtkAttachRecover", attachRecover);
        setNum("MtkAttachFirstResult", (uint32_t)rc);
        IOLog("MtkWlan: attach failed (%d), WFSYS reset and retry\n", rc);
        fwOwn();
        drvOwn();
        rc = hwStart();
        if (rc && rc != -3 && pciFlr()) {
            fwOwn();
            if (drvOwn() > 0) rc = hwStart();
        }
        setNum("MtkAttachRecoverResult", (uint32_t)rc);
    }
    if (rc) return rc;
    setProperty("MtkMilestone", "W6");
    // 0.9.0: station ready, then the front end (link down) and the tick; the connection manager scans and joins
    // d328: a failed station init (the efuse/MCU read can time out on some boots) must not leave the driver dead.
    // Re-download the firmware and retry the station init up to two times before giving up.
    int hi = hwInit();
    for (int t = 0; t < 2 && hi != 0; t++) {
        ++attachRecover;
        setNum("MtkAttachRecover", attachRecover);
        setNum("MtkInitFirstResult", (uint32_t)hi);
        IOLog("MtkWlan: station init failed (%d), firmware reload and retry %d\n", hi, t + 1);
        fwOwn();
        drvOwn();
        hi = (hwStart() == 0) ? hwInit(true) : -1;
        setNum("MtkInitRetryResult", (uint32_t)hi);
    }
    setNum("MtkInitRetried", hi == 0 ? (uint32_t)attachRecover : 0xffffffffu);
    if (hi == 0) {
        scanWanted = true;
        netStage();
    }
    setNum("MtkIrqCount", irqCount);
    setNum("MtkRxEvents", rxEvents);
    setNum("MtkRxUnmatched", rxUnmatched);
    return hi;
}

// PCIe function level reset, the last resort when WFSYS reset did not bring the chip back. Config space (BARs, MSI)
// is saved and restored around it by IOPCIFamily, as for sleep. false when the card does not offer FLR.
bool MtkWlan::pciFlr() {
    uint8_t cap = 0;
    if (!pci->findPCICapability(kIOPCIPCIExpressCapability, &cap) || !cap) { flrUnsupported++; return false; }
    if (!(pci->configRead32(cap + 4) & (1u << 28))) {            // Device Capabilities: Function Level Reset
        flrUnsupported++;
        setNum("MtkFlrUnsupported", flrUnsupported);
        return false;
    }
    if (irqIndex >= 0) pci->disableInterrupt(irqIndex);
    pci->saveDeviceState();
    pci->configWrite16(cap + 8, pci->configRead16(cap + 8) | (1u << 15));   // Device Control: Initiate FLR
    IOSleep(100);                                                 // PCIe: 100 ms before the function is used again
    pci->restoreDeviceState();
    pci->setMemoryEnable(true);
    pci->setBusMasterEnable(true);
    if (irqIndex >= 0) pci->enableInterrupt(irqIndex);
    attachFlr++;
    setNum("MtkFlr", attachFlr);
    IOLog("MtkWlan: PCIe function level reset done\n");
    return true;
}

// mt7925_pci_shutdown -> mt7925e_unregister_device: driver own, DMA off, WFSYS reset. Without it a warm restart
// leaves the firmware running and the DMA rings pointing at freed host memory; the next boot's patch download fails
// (N-177, "W3 fail: patch download") and the card can drop off the bus until a cold power-off (I-081)
void MtkWlan::quiesce(const char *why) {
    if (quiesced || !pci || !mmio) return;
    stopCsiCapture();
    stopSramWindow();
    quiesced = true;
    if (timer) timer->cancelTimeout();
    if (irqIndex >= 0) pci->disableInterrupt(irqIndex);
    rawWrite(WFDMA0_HOST_INT_ENA, 0);
    rawWrite(PCIE_MAC_INT_ENABLE, 0);
    int drv = drvOwn();
    rawWrite(WFDMA0_GLO_CFG, rawRead(WFDMA0_GLO_CFG) & ~(GLO_TX_DMA_EN | GLO_RX_DMA_EN));
    bool idle = pollMsec(WFDMA0_GLO_CFG, GLO_TX_DMA_BUSY | GLO_RX_DMA_BUSY, 0, 100, 1);
    rmw(WFSYS_SW_RST_B_REG, 1u << 0, 0);
    IOSleep(50);
    rmw(WFSYS_SW_RST_B_REG, 1u << 0, 1u << 0);
    bool rst = pollMsec(WFSYS_SW_RST_B_REG, 1u << 4, 1u << 4, 500, 10);
    pci->setBusMasterEnable(false);                               // no DMA into host memory past this point
    IOLog("MtkWlan: quiesced for %s (drv_own %d, dma idle %d, wfsys reset %d)\n", why, drv, idle, rst);
}

// d296/d297: Windows-parity register telemetry. A working Windows MT6639 (same card, 5.7.0.6054, two
// different APs) reads the DMASHDL/MDP/CONN_ON blocks byte-identically, so those are AP-independent one-time
// init values and the macOS side can be compared against them directly:
//   0x7C026004=0x00000000 (no bypass)   0x7C026008=0x7005800F   0x7C02600C=0x003E1000
//   0x7C026010=0xFFF00000               0x7C02601C=0x00180001   0x7C026020=0x0FFF0010
//   0x7C026060=0x11110101               0x7C026070=0x76543210
//   0x820CC800=0x0003C200               0x820CC804=0x00013400
//   0x7C0242F0=0x0000C014               0x7C027038=0x00000033   0x7C0600F0=0x00000003
//   0x820C0000=0xFFF00004               0x820C000C=0x0BC00BC0   0x820C0018=0x00400040
//   0x820C4000=0x00000003               0x820C4114=0x000008EB   0x820C4118=0x00000FFF
// The Windows run also proved these are NOT live page-occupancy counters (constant at 650 Mbps on the STA and
// ~700 Mbps to the AP), so only the absolute values are meaningful. All reads below are plain BAR MMIO
// (cheap); the MCU mailbox is not used, unlike the Windows FuncGetCr path.
void MtkWlan::winParitySnap() {
    char b[320];
    snprintf(b, sizeof(b),
             "dmashdl %08x %08x %08x %08x %08x %08x %08x %08x | mdp %08x %08x | wfdma %08x %08x | conn %08x"
             " | ple %08x %08x %08x | pse %08x %08x %08x",
             rr(0x7c026004), rr(0x7c026008), rr(0x7c02600c), rr(0x7c026010),
             rr(0x7c02601c), rr(0x7c026020), rr(0x7c026060), rr(0x7c026070),
             rr(0x820cc800), rr(0x820cc804),
             rr(0x7c0242f0), rr(0x7c027038), rr(0x7c0600f0),
             rr(0x820c0000), rr(0x820c000c), rr(0x820c0018),
             rr(0x820c4000), rr(0x820c4114), rr(0x820c4118));
    setProperty("MtkWinParity", b);
    psePleReads++;
}

// d298 (Windows evidence 2026-11-21, 5.7.0.6054, same card, two different APs): the settled values of these
// registers are byte-identical across APs/channels/vendors on a working Windows box, but the macOS driver's
// post-init readback differs in 9 of them. Apply the Windows values here and read them back so the next read
// tells us whether (a) our writes stick, or (b) the firmware overwrote them after init.
void MtkWlan::winParityApply() {
    if (!winParityFix) return;
    rawWrite(0x7c026008, 0x7005800fu);   // PKT_MAX_SIZE (PSE 0x7005 / PLE 0x800F)
    rawWrite(0x7c02600c, 0x003e1000u);   // GROUP_EN
    rawWrite(0x7c026010, 0xfff00000u);   // REFILL
    rawWrite(0x7c02601c, 0x00180001u);   // PAGE_SIZE (PSE 1 / PLE 0x18)
    for (uint32_t a = 0x7c026020u; a <= 0x7c02602cu; a += 4) rawWrite(a, 0x0fff0010u); // QUOTA0..3
    rawWrite(0x7c026060, 0x11110101u);   // QMAP0
    rawWrite(0x7c026064, 0x00000000u);   // QMAP1
    rawWrite(0x7c026070, 0x76543210u);   // PRI0
    rawWrite(0x820cc800, 0x0003c200u);   // MDP_DCR0
    rawWrite(0x820cc804, 0x00013400u);   // MDP_DCR1
    rawWrite(0x7c0242f0, 0x0000c014u);   // WFDMA 0xD42F0
    rawWrite(0x7c027038, 0x00000033u);   // WFDMA 0xD7038
    winParityApplies++;
    setNum("MtkWinParityApplies", winParityApplies);
    winParitySnap();
}

IOReturn MtkWlan::queryFwLogBase() {
    if (!isMt7927 || strcmp(mtk_fw_ram_sha256, "33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80") ||
        strcmp(mtk_fw_patch_sha256, "672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d"))
        return kIOReturnUnsupported;
    auto &q = fwLogBase;
    if (q.state != MtkFwLogBase::Unused) return kIOReturnSuccess; // idempotent for this driver instance
    if (!workLoop || !workLoop->inGate() || reloadInProgress || fwDead || !mmio ||
        !linkUp || !portOpen || joinState != 5 || disconnectPending || deauthPending || switchPending ||
        !txMcu.n || !txMcu.bufs.va || !txMcu.desc.va)
        return kIOReturnNotReady;
    if (cmdTrace.active || dispatchTrace.depth || rawRead(txMcu.regs + 12) != txMcu.head)
        return kIOReturnBusy; // normal TX DMA queue ownership, never the reported log address
    uint8_t request[MtkFwLogBase::requestSize];
    const uint8_t seq = nextSeq();
    MtkFwLogBase::request(request, seq);
    q.arm(seq, att.epoch(), ioNowMs());
    if (txSend(txMcu, request, sizeof(request), false)) q.state = MtkFwLogBase::SubmitFailed;
    publishFwLogBase();
    return kIOReturnSuccess;
}

IOReturn MtkWlan::startIpiProbe() {
    if (!isMt7927 || strcmp(mtk_fw_ram_sha256, "33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80") ||
        strcmp(mtk_fw_patch_sha256, "672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d"))
        return kIOReturnUnsupported;
    if (!workLoop || !workLoop->inGate()) return kIOReturnNotReady;
    if (ipi.phase != MtkIpiProbe::Idle) return kIOReturnSuccess;
    if (!ipi.canArm() || csi.active() || sramWindow.active()) return kIOReturnBusy;
    MtkBandIdleQuery::Owner owner{};
    if (!bandIdleOwner(owner) || owner.band != 1 || !bandIdle.fresh(owner, ioNowMs()) ||
        !mmio || !txMcu.n || !txMcu.bufs.va || !txMcu.desc.va) return kIOReturnNotReady;
    if (cmdTrace.active || dispatchTrace.depth || rawRead(txMcu.regs + 12) != txMcu.head)
        return kIOReturnBusy;
    uint8_t packet[MtkIpiProbe::requestSize];
    const uint8_t seq = nextSeq();
    if (!MtkIpiProbe::request(packet, seq)) return kIOReturnBadArgument;
    if (txSend(txMcu, packet, sizeof(packet), false)) return kIOReturnIOError;
    ipiSequence = seq;
    ipiHome = owner;
    ipi.arm(seq, ioNowMs());
    publishIpiProbe();
    return kIOReturnSuccess;
}

bool MtkWlan::handleIpiEvent(const uint8_t *p, unsigned n, unsigned cap, uint8_t ring) {
    if (!p || n < 44 || n > cap || (p[3] >> 3) != 7 || (p[2] & 15) == 1) return false;
    const bool event = p[36] == 0x36;
    const bool ack = p[36] == 1 && n >= 52 && MtkLmacMib::le32(p + 44) == 0x36;
    if (!event && !ack) return false;
    if (!workLoop || !workLoop->inGate() || reloadInProgress) return true;
    MtkBandIdleQuery::Owner owner{};
    const bool same = ipiSequence && bandIdleOwner(owner) && owner.same(ipiHome);
    const auto previous = ipi.phase;
    if (ipi.observe(p, n, cap, ring, ioNowMs(), same) || previous != ipi.phase) publishIpiProbe();
    // A delayed ACK for CID 0x36 must not complete an unrelated command
    // that later recycles its four-bit sequence.
    return true;
}

void MtkWlan::tickIpiProbe() {
    MtkBandIdleQuery::Owner owner{};
    ipi.tick(ioNowMs(), bandIdleOwner(owner) && owner.same(ipiHome));
    if (!ipi.active()) publishIpiProbe();
}

void MtkWlan::publishIpiProbe() {
    char row[640];
    ipi.format(row, sizeof(row));
    size_t used = strlen(row);
    snprintf(row + used, sizeof(row) - used, " seq=%u fw=%u attempt=%u channel=%u hardware_band=%u",
             unsigned(ipiSequence), ipiHome.fw, ipiHome.attempt, unsigned(ipiHome.ch), unsigned(ipiHome.band));
    setProperty("MtkIpiProbe", row);
}

void MtkWlan::publishFwLogBase() {
    const auto &q = fwLogBase;
    char wire[2 * sizeof(q.wire) + 1] = {};
    for (unsigned i = 0; i < q.wireSize; ++i) snprintf(wire + 2 * i, 3, "%02x", q.wire[i]);
    char row[320];
    snprintf(row, sizeof(row),
             "%s cid=0x0b tag=5 type=1 seq=%u fw_epoch=%u sent_ms=%llu elapsed_ms=%llu "
             "ack=%u status=0x%x malformed=%u addr=0x%08x ring=%u reply=%s",
             q.label(), unsigned(q.seq), q.epoch, q.sent, ioNowMs() - q.sent,
             unsigned(q.ackSeen), q.status, q.malformed, q.address, unsigned(q.lastRing), q.wireSize ? wire : "none");
    setProperty("MtkFwLogBaseQuery", row);
}

bool MtkWlan::fwLogConfigOwner() const {
    return !reloadInProgress && !fwDead && mmio && linkUp && portOpen && joinState == 5 &&
           !disconnectPending && !deauthPending && !switchPending &&
           fwLogConfig.epoch == att.epoch() && fwLogConfig.attempt == att.attemptsStarted() &&
           !memcmp(fwLogConfig.peer, tgtBssid, sizeof(tgtBssid));
}

IOReturn MtkWlan::queryFwLogConfig() {
    if (!isMt7927 || strcmp(mtk_fw_ram_sha256, "33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80") ||
        strcmp(mtk_fw_patch_sha256, "672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d"))
        return kIOReturnUnsupported;
    if (!workLoop || !workLoop->inGate() || reloadInProgress) return kIOReturnNotReady;
    auto &q = fwLogConfig;
    if (q.used) return fwLogConfigOwner() ? kIOReturnSuccess : kIOReturnNotReady;
    q.epoch = att.epoch();
    q.attempt = att.attemptsStarted();
    memcpy(q.peer, tgtBssid, sizeof(tgtBssid));
    if (!fwLogConfigOwner() || !txMcu.n || !txMcu.desc.va || !txMcu.bufs.va)
        return kIOReturnNotReady;
    q.used = true;
    q.started = ioNowMs();
    publishFwLogConfig();
    serviceFwLogConfig();
    return kIOReturnSuccess;
}

void MtkWlan::serviceFwLogConfig() {
    auto &q = fwLogConfig;
    const uint64_t now = ioNowMs();
    if (q.expire(now, fwLogConfigOwner())) publishFwLogConfig();
    if (!q.active() || q.rows[q.current].state != MtkFwLogConfig::Queued) return;
    if (cmdTrace.active || dispatchTrace.depth || bandIdle.pending || fwLogBase.state == MtkFwLogBase::Pending ||
        lmacMib.state == MtkLmacMib::WAIT || homeNoise.step != MtkHomeNoise::idle ||
        !txMcu.n || !txMcu.desc.va || !txMcu.bufs.va || rawRead(txMcu.regs + 12) != txMcu.head) return;
    const uint8_t seq = nextSeq();
    uint8_t packet[MtkFwLogConfig::requestSize];
    MtkFwLogConfig::request(packet, q.current, seq);
    q.arm(seq, now);
    if (txSend(txMcu, packet, sizeof(packet), false)) q.rows[q.current++].state = MtkFwLogConfig::SendFailed;
    publishFwLogConfig();
}

void MtkWlan::publishFwLogConfig() {
    const auto &q = fwLogConfig;
    static const char *const properties[] = {"MtkFwLogDropFront", "MtkFwLogSemaEn", "MtkFwLogEvtBlock"};
    unsigned verified = 0;
    for (unsigned i = 0; i < q.count; ++i) {
        const auto &r = q.rows[i];
        const bool valid = r.state == MtkFwLogConfig::Verified;
        if (valid) ++verified;
        char raw[sizeof(r.raw) * 2 + 1] = {};
        for (unsigned j = 0; j < r.rawSize; ++j) snprintf(raw + j*2, 3, "%02x", r.raw[j]);
        char line[400];
        snprintf(line, sizeof(line),
                 "%s key=%s value=%s seq=%u ring=%u elements=%u items=%u bytes=%u "
                 "ack=%u status=0x%x malformed=%u raw=%s",
                 MtkFwLogConfig::label(r.state), q.key(i), valid ? (r.value ? "1" : "0") : "unknown",
                 r.seq, r.ring, r.elements, r.items, r.bytes, r.ack, r.status, r.malformed,
                 r.rawSize ? raw : "none");
        setProperty(properties[i], line);
    }
    char summary[144];
    snprintf(summary, sizeof(summary), "%s verified=%u/%u fw_epoch=%u attempt=%u started_ms=%llu",
             q.active() ? "pending" : (verified == q.count ? "verified" : "incomplete"),
             verified, q.count, q.epoch, q.attempt, q.started);
    setProperty("MtkFwLogConfig", summary); // publish after corresponding rows
}

bool MtkWlan::sramWindowOwner() const {
    const auto &w=sramWindow;
    return !reloadInProgress && !fwDead && !quiesced && mmio && linkUp && portOpen && joinState==5 &&
           !switchPending && !deauthPending && !disconnectPending && !scanRunning && !awdlRocHeld &&
           att.epoch()==w.epoch && att.attemptsStarted()==w.attempt && tgtCh==w.ch && tgtRfBand==w.band &&
           feMode==w.role && devBand==w.radio && !memcmp(tgtBssid,w.peer,sizeof(w.peer));
}

IOReturn MtkWlan::startSramWindow() {
    using W=MtkSramWindow;
    auto &w=sramWindow;
    if (!workLoop || !workLoop->inGate() || !remapLock || reloadInProgress) return kIOReturnNotReady;
    if (w.phase!=W::Never) return kIOReturnSuccess;
    if (csi.active() || ipi.active()) return kIOReturnBusy;
    if (!tgtCh || MtkFwLogConfig::zeros(tgtBssid,6)) return kIOReturnNotReady;
    w.epoch=att.epoch(); w.attempt=att.attemptsStarted();
    w.ch=tgtCh; w.band=tgtRfBand; w.role=static_cast<uint8_t>(feMode); w.radio=devBand;
    memcpy(w.peer,tgtBssid,sizeof(w.peer));
    if (!sramWindowOwner()) return kIOReturnNotReady;
    // This existing action also requires the exact 5275 RAM/patch and claimed chip.
    const IOReturn rc=queryFwLogBase();
    if (rc!=kIOReturnSuccess) return rc;
    w.phase=W::Forward; w.start=ioNowMs();
    w.deadline=w.start+W::prepareMs;
    publishSramWindow();
    return kIOReturnSuccess;
}

void MtkWlan::noteSramWindow(const uint8_t *p,unsigned n,unsigned cap,uint8_t source) {
    auto &w=sramWindow;
    if (!workLoop || !workLoop->inGate() || w.epoch!=att.epoch() || reloadInProgress || fwDead) return;
    // EvtBlock is a firmware-global setting. Restoration remains possible after disassociation.
    if (w.phase!=MtkSramWindow::ConfirmOff && !sramWindowOwner()) return;
    w.observe(p,n,cap,source,ioNowMs());
}

void MtkWlan::serviceSramWindow() {
    using W=MtkSramWindow;
    auto &w=sramWindow;
    if (!w.active() || !workLoop || !workLoop->inGate()) return;
    const uint64_t now=ioNowMs();
    const W::Phase prior=w.phase;
    if (w.epoch!=att.epoch() || reloadInProgress) {
        if (w.current>=0) w.finishRead(W::Timeout,now);
        w.error="firmware-generation-ended"; w.phase=W::Done; publishSramWindow(); return;
    }
    const bool cleanup=w.phase==W::Restore || w.phase==W::ConfirmOff;
    if (!cleanup && !sramWindowOwner()) {
        w.fail("association-changed",now); publishSramWindow(); return;
    }
    if (!cleanup && now>=w.deadline && w.phase!=W::Hold) {
        w.fail("stage-deadline",now); publishSramWindow(); return;
    }
    if (w.current>=0) {
        const auto &r=w.reads[w.current];
        if (now>=r.sent && now-r.sent<W::replyMs) return;
        w.finishRead(W::Timeout,now);
    }
    const auto txReady=[&]() {
        return !fwDead && !quiesced && mmio && txMcu.n && txMcu.desc.va && txMcu.bufs.va &&
               !cmdTrace.active && !dispatchTrace.depth && !bandIdle.pending &&
               rawRead(txMcu.regs+12)==txMcu.head;
    };
    const auto read=[&](unsigned slot) {
        auto &r=w.reads[slot];
        if (r.result!=W::Queued || !w.room() || !txReady()) return;
        if (!cleanup && (lmacMib.state==MtkLmacMib::WAIT || homeNoise.step!=MtkHomeNoise::idle)) return;
        uint8_t packet[MtkFwLogConfig::requestSize];
        MtkFwLogConfig::request(packet,r.key,r.seq);
        w.arm(slot,now);
        if (txSend(txMcu,packet,sizeof(packet),false)) w.finishRead(W::SubmitFailed,now);
    };
    const auto write=[&](bool on) {
        uint8_t packet[MtkFwLogConfig::requestSize];
        W::setEvt(packet,w.setSeq,on);
        return txSend(txMcu,packet,sizeof(packet),false)==0;
    };
    switch(w.phase) {
    case W::Forward: {
        if (fwLogBase.state==MtkFwLogBase::Pending) break;
        if (fwLogBase.state!=MtkFwLogBase::Returned || fwLogBase.address!=MtkFwLogHeader::base) {
            w.fail("no-validated-ring",now); break;
        }
        if (queryFwLogConfig()!=kIOReturnSuccess) { w.fail("forward-unavailable",now); break; }
        if (fwLogConfig.active()) break;
        bool ok=fwLogConfigOwner();
        for (unsigned i=0;i<3;++i) {
            const auto &r=fwLogConfig.rows[i];
            ok &= r.state==MtkFwLogConfig::Verified && r.value==unsigned(i==0) && r.bytes==3 &&
                  r.rawSize==3 && !memcmp(r.raw,i==0?"0x1":"0x0",3);
        }
        if (!ok) { w.fail("forward-values-or-format",now); break; }
        uint16_t avoid=0;
        for (uint8_t seq=1;seq<16;++seq)
            if (bandIdle.sequenceUsed(seq) || fwLogBase.reserved(seq) || fwLogConfig.reserved(seq) || csi.reserved(seq))
                avoid|=static_cast<uint16_t>(1u<<seq);
        if (!w.plan(avoid)) { w.fail("read-sequences-unavailable",now); break; }
        // SET has no positive-result dependency. Both writes use a protected slot belonging
        // to a completed GET. It can never be selected by a future GET or an ordinary command.
        w.setSeq=fwLogConfig.rows[2].seq;
        w.phase=W::Reverse;
        break;
    }
    case W::Reverse: {
        read(w.reverse);
        const auto &r=w.reads[w.reverse];
        if (r.result==W::Waiting || r.result==W::Queued) break;
        if (r.result!=W::Returned || r.value!=unsigned(r.key==0)) { w.fail("reverse-values-or-reply",now); break; }
        if (++w.reverse==3) w.phase=W::Before;
        break;
    }
    case W::Before:
        w.before=sampleSramWindow(false);
        if (!w.before) w.fail("before-snapshot",now);
        else w.phase=W::Enable;
        break;
    case W::Enable:
        if (!txReady()) break;
        // Arm cleanup before submitting the only state-changing value.
        w.dirty=true;
        if (!write(true)) { w.fail("enable-submit",now); break; }
        ++w.writesOn; w.enabledAt=now; w.phase=W::ConfirmOn; w.deadline=now+W::restoreWaitMs;
        break;
    case W::ConfirmOn: {
        read(3);
        const auto &r=w.reads[3];
        if (r.result==W::Queued || r.result==W::Waiting) break;
        if (r.result!=W::Returned || r.value!=1) { w.fail("enable-readback",now); break; }
        w.confirmedOn=true; w.phase=W::Hold; w.deadline=now+W::holdMs;
        break;
    }
    case W::Hold:
        if (now<w.deadline) break;
        w.after=sampleSramWindow(true);
        if (!w.after) w.fail("after-snapshot",now);
        else { w.phase=W::Restore; w.deadline=now+W::restoreWaitMs; }
        break;
    case W::Restore:
        if (w.tries>=3) {
            w.error="restore-unconfirmed"; w.phase=W::Done; break;
        }
        if (!txReady()) {
            if (now>=w.deadline) {
                w.reads[4+w.tries++].result=W::Busy;
                w.deadline=now+W::restoreWaitMs;
                publishSramWindow();
            }
            break;
        }
        ++w.tries;
        if (!write(false)) {
            w.reads[3+w.tries].result=W::SubmitFailed; w.deadline=now+W::restoreWaitMs;
            publishSramWindow(); break;
        }
        ++w.writesOff;
        w.phase=W::ConfirmOff; w.deadline=now+W::restoreWaitMs;
        break;
    case W::ConfirmOff: {
        const unsigned slot=3+w.tries;
        read(slot);
        auto &r=w.reads[slot];
        if (r.result==W::Queued && now>=w.deadline) r.result=W::Busy;
        if (r.result==W::Queued || r.result==W::Waiting) break;
        if (r.result==W::Returned && !r.value) { w.restored=true; w.dirty=false; w.phase=W::Done; }
        else { w.phase=W::Restore; w.deadline=now+W::restoreWaitMs; }
        break;
    }
    default: break;
    }
    if (w.phase!=prior) publishSramWindow();
}

void MtkWlan::publishSramWindow() {
    using W=MtkSramWindow;
    const auto &w=sramWindow;
    char reads[320]={};
    unsigned used=0;
    for (unsigned i=0;i<7 && used+40<sizeof(reads);++i) {
        const auto &r=w.reads[i];
        const int n=snprintf(reads+used,sizeof(reads)-used,"%s%u:k%u/s%u/%s/%s/0x%x",
                             i?",":"",i,unsigned(r.key),unsigned(r.seq),W::resultName(r.result),
                             r.result==W::Returned?(r.value?"1":"0"):"?",r.status);
        if (n<=0 || unsigned(n)>=sizeof(reads)-used) break;
        used+=unsigned(n);
    }
    const char *result=w.active()?"pending":w.dirty?"restore-unconfirmed":
        w.restored && w.confirmedOn && w.before && w.after && !strcmp(w.error,"none") ? "completed" : "incomplete";
    char row[696];
    snprintf(row,sizeof(row),"%s phase=%s reason=%s fw_epoch=%u attempt=%u ch=%u before=%u after=%u "
             "set_seq=%u on_submitted=%u on_readback=%u off_submitted=%u off_readback=%u "
             "restore_required=%u elapsed_ms=%llu reads=%s",
             result,W::phaseName(w.phase),w.error,w.epoch,w.attempt,unsigned(w.ch),w.before,w.after,
             unsigned(w.setSeq),w.writesOn,w.confirmedOn,w.writesOff,w.restored,w.dirty,ioNowMs()-w.start,reads);
    setProperty("MtkSramWindow",row);
}

void MtkWlan::stopSramWindow() {
    using W=MtkSramWindow;
    auto &w=sramWindow;
    if (!w.active() || !workLoop || !workLoop->inGate()) return;
    if (w.phase!=W::Restore && w.phase!=W::ConfirmOff) w.fail("driver-stopping",ioNowMs());
    if (!w.dirty) { publishSramWindow(); return; }
    // On teardown the normal timer is about to stop. Only here, briefly drive its same
    // rollback path on the gate. Never dispatch into this loop from an active RX handler.
    if (!dispatchTrace.depth && !cmdTrace.active && !reloadInProgress && !fwDead && mmio &&
        rxMcu.n && rxMcu.desc.va && rxMcu.bufs.va && rxData.n && rxData.desc.va && rxData.bufs.va) {
        const uint64_t until=ioNowMs()+1000;
        while (w.active() && ioNowMs()<until) {
            w.reap(ioNowMs(),false);
            serviceSramWindow();
            pollRx();
            for (unsigned i=0;i<8;++i) {
                uint32_t n=0;
                const uint8_t *p=rxPoll(rxMcu,&n);
                if (!p) break;
                dispatchRx(p,n,MtkDispatchTrace::MCU); rxRelease(rxMcu);
            }
            IOSleep(1);
        }
    }
    if (w.active()) {
        if (w.current>=0) w.finishRead(W::Timeout,ioNowMs());
        w.error="teardown-restore-unconfirmed"; w.phase=W::Done;
    }
    publishSramWindow();
}

// A CSI event can contain third-party transmitter addresses and raw I/Q. Consume
// it before the ordinary unsolicited-event diagnostics, even outside a capture.
bool MtkWlan::csiData(const uint8_t *p, unsigned n, unsigned cap) {
    return p && n > 36 && cap > 36 && (p[3] >> 3) == 7 && (p[2] & 15) != 1 && p[36] == 0x4a;
}

bool MtkWlan::csiOwner() const {
    return isMt7927 && !reloadInProgress && !fwDead && !quiesced && mmio && ifEnabled &&
           feMode == MTK_FE_NATIVE && linkUp && portOpen && joinState == 5 && !switchPending &&
           !disconnectPending && !deauthPending && !scanRunning && !awdlRocHeld &&
           tgtRfBand == MTK_RF_5G && devBand == 1 && tgtCh == csi.ch &&
           operatingBw() == csi.width && (!csi.width || chCenter == csi.center) &&
           att.epoch() == csi.epoch && att.attemptsStarted() == csi.attempt &&
           csi.association && opAssociationPhy(const_cast<MtkWlan *>(this), tgtBssid) == csi.association;
}

IOReturn MtkWlan::startCsiCapture() {
    if (!isMt7927 || strcmp(mtk_fw_ram_sha256, "33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80") ||
        strcmp(mtk_fw_patch_sha256, "672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d"))
        return kIOReturnUnsupported;
    if (!workLoop || !workLoop->inGate() || reloadInProgress) return kIOReturnNotReady;
    if (csi.phase != CsiWindow::Idle) return kIOReturnSuccess;
    // Keep an already-producing session under its original owner's control.
    if (csi.preexisting || sramWindow.active() || ipi.active()) return kIOReturnBusy;
    csi.epoch = att.epoch();
    csi.attempt = att.attemptsStarted();
    csi.ch = tgtCh;
    csi.width = operatingBw();
    csi.center = csi.width ? chCenter : tgtCh;
    csi.association = opAssociationPhy(this, tgtBssid);
    memcpy(csi.peer, tgtBssid, sizeof(csi.peer));
    if (!csiOwner() || !txMcu.n || !txMcu.bufs.va || !txMcu.desc.va) return kIOReturnNotReady;
    if (cmdTrace.active || dispatchTrace.depth || rawRead(txMcu.regs + 12) != txMcu.head) return kIOReturnBusy;

    // Each CID/sequence pair has a single meaning throughout the capture and
    // its late-reply quarantine. STOP retransmissions are identical.
    csi.startSeq = nextSeq();
    __atomic_store_n(&csi.sequences, uint16_t(1u << csi.startSeq), __ATOMIC_RELAXED);
    csi.stopSeq = nextSeq();
    __atomic_fetch_or(&csi.sequences, uint16_t(1u << csi.stopSeq), __ATOMIC_RELAXED);
    uint8_t packet[MtkCsiCapture::requestSize];
    const uint64_t now = ioNowMs();
    if (MtkCsiCapture::request(packet, 1, true, csi.startSeq) && !txSend(txMcu, packet, sizeof(packet), false)) {
        csi.startSubmitted = true;
        csi.phase = CsiWindow::Start;
        csi.deadline = now + 2000;
    } else {
        csi.phase = CsiWindow::Done;
        csi.reason = "start-submit-failed";
        __atomic_store_n(&csi.sequences, 0, __ATOMIC_RELAXED);
    }
    publishCsiCapture();
    return kIOReturnSuccess;
}

bool MtkWlan::handleCsiEvent(const uint8_t *p, unsigned n, unsigned cap, uint8_t source) {
    const bool data = csiData(p, n, cap);
    const bool result = p && n >= 52 && cap >= 52 && (p[3] >> 3) == 7 && (p[2] & 15) != 1 &&
                        p[36] == 1 && p[44] == 0x4a && csi.reserved(p[37]);
    if (!data && !result) return false;
    // FW init can drain the rings from an off-gate worker. Drop these packets
    // there without accessing the transaction's gate-owned mutable state.
    if (!workLoop || !workLoop->inGate() || reloadInProgress || fwDead) return true;
    if (data && csi.phase == CsiWindow::Idle) csi.preexisting = true;
    if (!csi.active() || csi.epoch != att.epoch()) return true;
    const uint64_t now = ioNowMs();
    if (now >= csi.deadline) return true;
    if (result) {
        uint32_t status;
        if (csi.phase == CsiWindow::Stop && csi.stopSubmitted &&
            MtkCsiCapture::ack(p, n, cap, source, csi.stopSeq, status)) {
            csi.stopAck.seen = true;
            csi.stopAck.status = status;
            if (!status) {
                csi.phase = CsiWindow::Done;
                csi.releaseAt = now + 1000;
            }
        } else if (csi.phase != CsiWindow::Stop && !csi.startAck.seen &&
                   MtkCsiCapture::ack(p, n, cap, source, csi.startSeq, status)) {
            csi.startAck.seen = true;
            csi.startAck.status = status;
            if (status) csi.reason = "start-rejected";
            else csi.phase = CsiWindow::Capture;
        }
        publishCsiCapture();
        return true;
    }
    if (csi.phase == CsiWindow::Stop || csi.startAck.status || !csiOwner()) return true;
    MtkCsiCapture::Sample sample{};
    const auto kind = MtkCsiCapture::parse(p, n, cap, source, csi.peer, 1, sample);
    if ((kind == MtkCsiCapture::Metadata || kind == MtkCsiCapture::InvalidSignal) &&
        !MtkCsiCapture::onChannel(sample, csi.ch, csi.center, csi.width)) {
        ++csi.otherGeometry;
        return true;
    }
    switch (kind) {
        case MtkCsiCapture::NotPeer: ++csi.other; break;
        case MtkCsiCapture::Fragment: ++csi.fragments; break;
        case MtkCsiCapture::InvalidSignal: ++csi.invalidSignal; csi.lastInvalid = sample; break;
        case MtkCsiCapture::Metadata:
            csi.phase = CsiWindow::Capture;
            ++csi.frames;
            csi.last = sample;
            for (auto &r : csi.ranges) {
                const auto &a = r.first;
                if (!r.count) {
                    r.first = sample;
                    r.minRssi = r.maxRssi = sample.rssi;
                    r.minSnr = r.maxSnr = sample.snr;
                } else if (a.version != sample.version || a.tx != sample.tx || a.rx != sample.rx || a.chain != sample.chain ||
                           a.cbw != sample.cbw || a.dbw != sample.dbw || a.primary != sample.primary ||
                           a.tones != sample.tones) {
                    continue;
                }
                ++r.count;
                if (sample.rssi < r.minRssi) r.minRssi = sample.rssi;
                if (sample.rssi > r.maxRssi) r.maxRssi = sample.rssi;
                if (sample.snr < r.minSnr) r.minSnr = sample.snr;
                if (sample.snr > r.maxSnr) r.maxSnr = sample.snr;
                break;
            }
            break;
        default: ++csi.invalid; break;
    }
    return true;
}

void MtkWlan::serviceCsiCapture() {
    if (!workLoop || !workLoop->inGate()) return;
    const uint64_t now = ioNowMs();
    if (csi.releaseAt && (now >= csi.releaseAt || att.epoch() != csi.epoch)) {
        __atomic_store_n(&csi.sequences, 0, __ATOMIC_RELAXED);
        csi.releaseAt = 0;
    }
    if (!csi.active()) return;
    if (csi.epoch != att.epoch() || reloadInProgress || fwDead || !mmio || quiesced) {
        csi.phase = CsiWindow::Done;
        csi.reason = "firmware-unavailable";
        csi.releaseAt = now + 1000;
        publishCsiCapture();
        return;
    }
    if (csi.phase != CsiWindow::Stop) {
        if (!csiOwner()) csi.reason = "association-changed";
        else if (now < csi.deadline && !csi.startAck.status && !strcmp(csi.reason, "none")) return;
        if (!strcmp(csi.reason, "none"))
            csi.reason = csi.frames ? "metadata" : csi.invalidSignal ? "invalid-signal" : "no-data";
        csi.phase = CsiWindow::Stop;
        csi.deadline = now + 1000;
        csi.retryAt = now;
        publishCsiCapture();
    }
    if (now >= csi.deadline) {
        csi.phase = CsiWindow::Done;
        csi.releaseAt = now + 1000;
        publishCsiCapture();
        return;
    }
    if (csi.stopSubmitted >= 3 || now < csi.retryAt || cmdTrace.active || dispatchTrace.depth ||
        !txMcu.n || !txMcu.desc.va || !txMcu.bufs.va || rawRead(txMcu.regs + 12) != txMcu.head)
        return;
    uint8_t packet[MtkCsiCapture::requestSize];
    if (MtkCsiCapture::request(packet, 1, false, csi.stopSeq) && !txSend(txMcu, packet, sizeof(packet), false))
        ++csi.stopSubmitted;
    csi.retryAt = now + 250;
    publishCsiCapture();
}

void MtkWlan::stopCsiCapture() {
    if (!workLoop || !workLoop->inGate() || !csi.active()) return;
    if (csi.phase != CsiWindow::Stop) csi.reason = "driver-stopping";
    serviceCsiCapture();
    if (dispatchTrace.depth || cmdTrace.active || !rxMcu.n || !rxMcu.desc.va || !rxMcu.bufs.va) return;
    // During detach/shutdown there will be no later timer to send STOP.
    // The bounded drain preserves ordinary events and only runs on the gate.
    while (csi.active() && ioNowMs() < csi.deadline) {
        for (unsigned i = 0; i < 8; ++i) {
            uint32_t n = 0;
            const uint8_t *p = rxPoll(rxMcu, &n);
            if (!p) break;
            dispatchRx(p, n, MtkDispatchTrace::MCU);
            rxRelease(rxMcu);
        }
        serviceCsiCapture();
        if (csi.active()) IOSleep(1);
    }
    serviceCsiCapture();
}

void MtkWlan::publishCsiCapture() {
    static const char *const phases[] = {"idle", "start", "capture", "stop", "done"};
    auto ack = [](const CsiWindow::Ack &a) { return !a.seen ? "none" : a.status ? "rejected" : "accepted"; };
    const char *cleanup = !csi.startSubmitted ? "not-started" :
        csi.stopAck.seen && !csi.stopAck.status ? "confirmed" :
        csi.phase == CsiWindow::Done ? "unconfirmed" : "pending";
    char sample[168] = "rssi=unknown snr=unknown rx=unknown cbw=unknown dbw=unknown band=unknown";
    if (csi.frames) {
        const auto &v = csi.last;
        snprintf(sample, sizeof(sample), "rssi=%d snr=%u rx=%u cbw=%u dbw=%u band=%u tx=%u chain=%u primary=%u tones=%u version=%u",
                 int(v.rssi), unsigned(v.snr), unsigned(v.rx), unsigned(v.cbw), unsigned(v.dbw),
                 unsigned(v.band), unsigned(v.tx), v.chain, unsigned(v.primary), unsigned(v.tones), unsigned(v.version));
    }
    char row[620];
    snprintf(row, sizeof(row), "phase=%s reason=%s start_submitted=%u start_ack=%s start_status=%u "
             "stop_submitted=%u stop_ack=%s stop_status=%u cleanup=%s frames=%u other=%u invalid=%u "
             "fragments=%u invalid_signal=%u invalid_rssi=%d invalid_snr=%u snr_units=raw %s "
             "fw_epoch=%u attempt=%u channel=%u center=%u width=%u other_geometry=%u rssi_units=raw", phases[csi.phase], csi.reason, unsigned(csi.startSubmitted),
             ack(csi.startAck), csi.startAck.status, csi.stopSubmitted, ack(csi.stopAck), csi.stopAck.status,
             cleanup, csi.frames, csi.other, csi.invalid, csi.fragments, csi.invalidSignal,
             int(csi.lastInvalid.rssi), unsigned(csi.lastInvalid.snr), sample, csi.epoch, csi.attempt,
             unsigned(csi.ch), unsigned(csi.center), unsigned(csi.width), csi.otherGeometry);
    for (unsigned i = 0; i < 2; ++i) {
        const auto &r = csi.ranges[i];
        if (!r.count) continue;
        const auto &s = r.first;
        char key[28], value[220];
        snprintf(key, sizeof(key), "MtkCsiRange%u", i);
        snprintf(value, sizeof(value), "n=%u rx=%u tx=%u chain=%u primary=%u cbw=%u dbw=%u tones=%u "
                 "rssi_min=%d rssi_max=%d snr_raw_min=%d snr_raw_max=%d",
                 r.count, unsigned(s.rx), unsigned(s.tx), s.chain, unsigned(s.primary), unsigned(s.cbw),
                 unsigned(s.dbw), unsigned(s.tones), r.minRssi, r.maxRssi, r.minSnr, r.maxSnr);
        setProperty(key, value);
    }
    setProperty("MtkCsiCapture", row);
}
