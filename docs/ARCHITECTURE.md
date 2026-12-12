# Architecture

The project is split into independent Wi-Fi and Bluetooth source trees.

## Wi-Fi

`wifi/core` contains the MT7927 PCIe core: firmware download, DMA, scan, association, security, packet classification, TX/RX, block acknowledgment, and macOS networking integration.

`wifi/native` contains the `IO80211` and Skywalk-facing native layer. It uses generated ABI declarations for known macOS kernel builds and is rebuilt independently from the core.

The core and native outputs have separate bundle identifiers, UUIDs, and source histories. Both must come from the same verified source revision.

## Bluetooth

The MtkBt source trees implement USB firmware loading for MediaTek Bluetooth functions. The standard loader and receive-path candidate are separate builds that share the `org.watchthelight.MtkBt` bundle identifier. Load one per test configuration.

`bluetooth/mt6639-hci-order` is an offline command-ordering component. It requires integration with a runtime USB transport before it can process host HCI commands.

## Firmware storage

Opaque vendor firmware is stored as ordered 256 KiB chunks in `vendor-blobs`. `tools/restore-vendor-blobs.sh` reconstructs each file in its build location and verifies its SHA-256 before compilation.
