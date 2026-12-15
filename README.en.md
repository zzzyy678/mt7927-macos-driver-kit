# MT7927 / MT6639 macOS Driver Kit

[简体中文](README.md) · **English**

[![Source validation](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![License and notices](https://img.shields.io/badge/License-ISC%20%2B%20component%20terms-blue.svg)](NOTICE.md)

MediaTek MT7927 Wi-Fi 7 and MT6639 / MT7925 Bluetooth driver source for **x86_64 macOS**. The Wi-Fi driver pairs a hardware-facing Core with a Native component that connects it to the macOS Wi-Fi stack.

> **Mainline source · [Prerelease 0.2.0-rc.1](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases/tag/v0.2.0-rc.1)**
>
> [Mainline changes](CHANGELOG.en.md#unreleased--main) include bounded partial scans, 5 GHz SAE channel recovery and stricter RX checks. [December 15 field results and open tests](docs/FIELD-2026-12-15.en.md)
>
> Mainline Core `C044BE23` booted with field Native `D0128619` and Bluetooth loader `0732E279`. The three public binaries passed local builds and offline tests. Hardware testing of the complete public set is pending. [Build identities](docs/SOURCE-REPRODUCIBILITY.en.md)

## Capabilities and validation

| Capability | Status | Implementation and evidence |
| --- | --- | --- |
| **2.4 GHz** | Field combination tested | HE20 with two spatial streams and WPA2-PSK. Low-load probes returned 176/192. |
| **5 GHz** | Field combination tested | EHT80 with two spatial streams and auto-join after reboot. A WPA2/WPA3 transition-mode AP negotiated SAE with PMF. Returning from 2.4 GHz took about 24 s. |
| **6 GHz** | Field combination tested | **Wi-Fi 7 EHT160 with two spatial streams**, confirmed by macOS and the AP, with WPA3-SAE and PMF. Three of four LAN tests reached 600 Mbps in each direction. |
| Channel widths and PHY modes | Implemented | Selection and fallback for 20, 40, 80, and 160 MHz, with link status for HT, VHT, HE, and EHT. Dedicated 40 MHz hardware validation is pending. |
| WPA2, WPA3, and transition mode | Historical hardware tests | WPA3-SAE was tested on all three bands. Tests on 2.4 and 5 GHz also confirmed SAE and PMF on transition-mode networks. [2.4 / 5 GHz validation](docs/WPA3-SUB6.md) |
| OWE and regulatory configuration | Implemented | Includes the Enhanced Open association path. `mtkcountry` takes a two-letter country or region code. |
| Native macOS Wi-Fi | Implemented | The system Wi-Fi menu can scan for and select networks, and report association status and the active PHY mode. |
| Bluetooth firmware loading and enumeration | Historical hardware tests | `MtkBt` loads the firmware and hands the USB interface back to macOS. MT6639 controller enumeration was verified. Bluetooth briefly reported off and recovered during field testing. |
| AWDL, AirDrop discovery, and Bluetooth RX | Experimental | AWDL interfaces and discovery have been observed on some devices. The Bluetooth RX candidate passes offline tests, with runtime transport still to be verified. |
| 320 MHz, EHT puncturing, MLO, AirDrop file transfer, and Wi-Fi and Bluetooth sleep/wake recovery | Unimplemented | See the full capability matrix. |

**6 GHz EHT160 · First LAN test** with Core `C044BE23` and the field Native measured **672.6 Mbps up and 881.6 Mbps down** over 20 seconds per direction. Download fell to 597.5 Mbps after one switch. On that association, a 90-second download averaged 615.7 Mbps with sustained reception after a home-channel visit. The retest reached 622.3/616.6 Mbps. Loss on 2.4 GHz, slow switches and missing scan results remain open. [Field retest and limits](docs/FIELD-2026-12-15.en.md) · [Earlier results](docs/FIELD-BASELINE-2026-12.md) · [Full capability matrix](docs/CAPABILITIES.en.md)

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
