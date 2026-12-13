# MT7927 / MT6639 macOS Driver Kit

[简体中文](README.md) · **English**

[![Source validation](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![License and notices](https://img.shields.io/badge/License-ISC%20%2B%20component%20terms-blue.svg)](NOTICE.md)

MediaTek MT7927 Wi-Fi 7 and MT6639 / MT7925 Bluetooth driver source for **x86_64 macOS**. The Wi-Fi driver pairs a hardware-facing Core with a Native component that connects it to the macOS Wi-Fi stack.

> **Mainline source · [Prerelease 0.2.0-rc.1](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases/tag/v0.2.0-rc.1)**
>
> The [changes since RC1](CHANGELOG.en.md#unreleased--main) cover scan cancellation, RX recovery checks and Bluetooth reset limits.
>
> The mainline source has passed local builds and offline tests. The public build removes two site-specific diagnostics and produces binaries with their own UUIDs and SHA-256 hashes. Hardware qualification is pending. “Historical hardware tests” refers to the specific builds used in those tests. [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md)

## Capabilities and validation

| Capability | Status | Implementation and evidence |
| --- | --- | --- |
| **2.4 GHz** | Historical hardware tests | HE20 with two spatial streams and WPA2-PSK. |
| **5 GHz** | Historical hardware tests | EHT80 with two spatial streams and auto-join after reboot. A WPA2/WPA3 transition-mode AP negotiated SAE with PMF. |
| **6 GHz** | Historical hardware tests | **Wi-Fi 7 EHT160 with two spatial streams**, confirmed by macOS and the AP, with WPA3-SAE and PMF. |
| Channel widths and PHY modes | Implemented | Selection and fallback for 20, 40, 80, and 160 MHz, with link status for HT, VHT, HE, and EHT. Dedicated 40 MHz hardware validation is pending. |
| WPA2, WPA3, and transition mode | Historical hardware tests | WPA3-SAE was tested on all three bands. Tests on 2.4 and 5 GHz also confirmed SAE and PMF on transition-mode networks. [2.4 / 5 GHz validation](docs/WPA3-SUB6.md) |
| OWE and regulatory configuration | Implemented | Includes the Enhanced Open association path. `mtkcountry` takes a two-letter country or region code. |
| Native macOS Wi-Fi | Implemented | The system Wi-Fi menu can scan for and select networks, and report association status and the active PHY mode. |
| Bluetooth firmware loading and enumeration | Historical hardware tests | `MtkBt` loads the firmware and hands the USB interface back to macOS. MT6639 controller enumeration was verified. |
| AWDL, AirDrop discovery, and Bluetooth RX | Experimental | AWDL interfaces and discovery have been observed on some devices. The Bluetooth RX candidate passes offline tests, with runtime transport still to be verified. |
| 320 MHz, EHT puncturing, MLO, AirDrop file transfer, and Wi-Fi and Bluetooth sleep/wake recovery | Unimplemented | See the full capability matrix. |

The warm 6 GHz LAN TCP retest measured **605.4 Mbps up and 633.9 Mbps down**. An earlier run with the same pair reached 572.7 / 429.7 Mbps and encountered a downlink receive stall. One switch from 5 GHz to 6 GHz also required a retry. Repeatable 600 Mbps in both directions, TX PHY under load, and sustained reception across channel-grant expiry remain open. [Field report](docs/FIELD-BASELINE-2026-12.md) · [Full capability matrix](docs/CAPABILITIES.en.md)

The upstream Linux MT7927 receive stall is tracked separately. [Linux issue #112](https://github.com/jetm/mediatek-mt7927-dkms/issues/112)

## Build

Build with Git, Python 3, and Xcode. The verified combination uses **macOS SDK 27.2 for Wi-Fi and macOS SDK 26.5 for Bluetooth**. Get prebuilt kext bundles from [Releases](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases), or clone the repository below to build from source. Replace the SDK path with the one on your build machine.

```sh
git clone https://github.com/zzzyy678/mt7927-macos-driver-kit.git
cd mt7927-macos-driver-kit
make verify
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

| Component | Source | Local bundle |
| --- | --- | --- |
| Wi-Fi Core | [`wifi/core`](wifi/core) | `wifi/core/out/MtkWlan.kext` |
| Wi-Fi Native | [`wifi/native`](wifi/native) | `wifi/native/integrated/out/MtkWlanNative.kext` |
| Bluetooth firmware loader | [`bluetooth/mtbt-0.2.5-source`](bluetooth/mtbt-0.2.5-source) | `bluetooth/mtbt-0.2.5-source/out/MtkBt.kext` |

Builds produce local files. Before loading the bundles, check the target macOS ABI, PCI/USB matching, OpenCore configuration, and offline recovery path. The Bluetooth experiment and standard loader share a bundle ID. Select one per configuration. [Installation and recovery](docs/INSTALL.en.md)

## Upstream projects

- **qqwqtzd’s MT7927 macOS port** was the hardware test baseline for early development. [Integration and porting notes](https://github.com/qqwqtzd/mt7927-hackintosh) · [Wi-Fi Core branch](https://github.com/qqwqtzd/WTLMtkWireless/tree/mt7927-port) · [Wi-Fi Native 0.4.15 source reference](https://github.com/qqwqtzd/WTLWifiMenu/commit/d23f0ddb7800bd43ef98132a5e68df4ed605dbc9) · [Bluetooth loader branch](https://github.com/qqwqtzd/WTLMtkBluetooth/tree/mt7927-port)
- **WatchTheLight Labs** developed the underlying macOS driver components. [WTLWireless](https://github.com/watchthelight-labs/WTLWireless) · [WTLWifiMenu](https://github.com/watchthelight-labs/WTLWifiMenu) · [WTLMtkBluetooth](https://github.com/watchthelight-labs/WTLMtkBluetooth)
- **Linux driver references** include the MediaTek Wi-Fi and Bluetooth drivers. See the project notices for additional sources and component terms. [mt76](https://github.com/torvalds/linux/tree/master/drivers/net/wireless/mediatek/mt76) · [btmtk](https://github.com/torvalds/linux/blob/master/drivers/bluetooth/btmtk.c) · [Licenses and attribution](NOTICE.md)

## Documentation and feedback

| Topic | Guide |
| --- | --- |
| Hardware, OS builds, and ABI | [Compatibility](docs/COMPATIBILITY.en.md) |
| Implementation, experiments, and open checks | [Capabilities](docs/CAPABILITIES.en.md) |
| UUIDs, SHA-256 hashes, and offline tests | [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md) · [Testing](docs/TESTING.en.md) |
| Changes and release process | [Changelog](CHANGELOG.en.md) · [Release guide](docs/RELEASE.en.md) |

For a [compatibility report](https://github.com/zzzyy678/mt7927-macos-driver-kit/issues/new/choose), include the source commit, macOS build, device IDs, and sanitized logs. Use the [private reporting route](SECURITY.en.md) for security issues. Project scripts and documentation use ISC. Components and firmware carry their own terms. [Licenses and attribution](NOTICE.md)
