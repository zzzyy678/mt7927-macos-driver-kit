# Compatibility

[简体中文](COMPATIBILITY.md) · [Project home](../README.en.md) · [Build and install](INSTALL.en.md)

## Build and runtime environments

| Area | Current boundary |
| --- | --- |
| Build host | The local rebuild was performed on an Apple silicon Mac with Xcode 27.2 (27B52). |
| Runtime architecture | The build scripts produce x86_64 kernel extensions for Intel x86_64 targets. |
| Build SDKs | Wi-Fi uses macOS SDK 27.2. Bluetooth uses macOS SDK 26.5. |
| Historical hardware tests | MT7927 Wi-Fi, MT6639 Bluetooth and macOS Tahoe 26 x86_64. Each result applies to the component identities recorded for that test. |
| Wi-Fi Native ABI | The private ABI headers come from macOS 26.7.1 `25G241`. Native's `Info.plist` supplies runtime metadata for `25G241` and `25G332`. |
| Device matching | Check the PCIe or USB conditions in each component's `Info.plist`. Enumeration, USB mapping and OpenCore configuration still need checking on individual boards using the same chipset. |

Native checks the kernel version and key class sizes at runtime. A successful ABI check meets that component's loading prerequisites. Boot, connectivity and traffic still need validation on each macOS build. [Native ABI notes](../wifi/native/abi/README.md)

## Hardware evidence and open checks

| Component or capability | Recorded evidence and limits |
| --- | --- |
| Current shared build | Local rebuild and offline checks passed. Hardware validation is pending. |
| 2.4 GHz | The historical baseline exercised WPA2-PSK and two-stream HE20. |
| 5 GHz | The historical baseline exercised two-stream EHT80 and negotiated SAE with PMF on a WPA2/WPA3 transition AP. |
| 6 GHz | The historical baseline exercised two-stream EHT160 with WPA3-SAE and PMF. Repeatable 600 Mbps in both directions and continued reception across channel grant expiry remain pending. |
| Bluetooth | The standard loader has loaded firmware and the controller has enumerated in field tests. The RX candidate and standalone HCI command-ordering component are experimental. Hardware records apply to their corresponding builds. |

See the [capability matrix](CAPABILITIES.en.md) for channel widths, security modes, AWDL and other features. See the [field report](FIELD-BASELINE-2026-12.md) and [build identities](SOURCE-REPRODUCIBILITY.en.md) for the corresponding evidence.
