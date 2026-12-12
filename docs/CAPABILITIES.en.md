# Capabilities and validation

[简体中文](CAPABILITIES.md) · [Project README](../README.en.md)

The shared source has completed local builds and offline tests. It removes two diagnostics tied to the field network, so its Core and Native binaries have their own UUIDs and SHA-256 values. Those binaries are pending hardware validation. “Historical hardware evidence” refers to the recorded behavior of an earlier build. [Build identities](SOURCE-REPRODUCIBILITY.md) · [December field report](FIELD-BASELINE-2026-12.md) · [Hardware compatibility](COMPATIBILITY.md)

| Status | Meaning |
|---|---|
| Historical hardware evidence | A recorded earlier build exercised the stated behavior on development hardware |
| Implemented | The shared source includes the path and hardware coverage is still incomplete |
| Passed offline tests | Tests of the current source passed. Hardware validation is pending |
| Experimental | The feature is for development or targeted tests and may require explicit opt-in |
| Not implemented | The current source lacks a complete implementation. Related macOS interfaces may return `kIOReturnUnsupported` |

## Wi-Fi

| Capability | Status | Evidence and limitations |
|---|---|---|
| MT7927 PCIe initialization and firmware load | Historical hardware evidence | Device initialization and firmware loading were exercised on a macOS Tahoe x86_64 development system |
| Infrastructure station mode | Historical hardware evidence | Scanning, authentication, association, rejoin and data transfer have been exercised. Field tests still saw some network-selection retries and receive stalls |
| 2.4 GHz | Historical hardware evidence | The December rollback reference exercised WPA2-PSK and two streams at HE20. Earlier builds also have pure SAE and WPA2/WPA3 transition-mode records |
| 5 GHz | Historical hardware evidence | The December rollback reference automatically associated at EHT80 with two streams. It selected WPA3-SAE with PMF on a transition-mode AP. Pure SAE and WPA2 were exercised in earlier tests |
| 6 GHz | Historical hardware evidence | On December 10 both Mac and AP reported EHT160, two streams, WPA3-SAE and PMF. The warm LAN TCP retest reached 605.4 Mbps up and 633.9 Mbps down. An earlier run reached 572.7 and 429.7 Mbps and had a downlink stall. Read-only checks on December 12 found no active 6 GHz BSS. Repeatable throughput, client TX PHY rate under load and delivery across actual channel-grant expiry are pending |
| 20, 40, 80 and 160 MHz | Implemented | Width selection and fallback paths are present. Hardware records cover 20, 80 and 160 MHz. Individual 40 MHz validation is pending |
| 2×2 MIMO | Historical hardware evidence | Recorded 5 GHz EHT80 and 6 GHz EHT160 links used two spatial streams |
| HT, VHT and HE | Implemented | The source includes capability and rate paths for these modes. Historical results include HE20 and HE160 |
| EHT / 802.11be | Historical hardware evidence | macOS reported an active `802.11be` link after cold boot in earlier testing. The EHT 80/160 MHz paths cover firmware setup, association checks, status and rate reporting |
| 320 MHz, EHT puncturing and multi-link operation (MLO) | Not implemented | Current EHT hardware records reach 160 MHz |
| WPA2-PSK | Historical hardware evidence | WPA2-PSK association and key installation have been exercised |
| WPA3-SAE | Historical hardware evidence | The source includes SAE H2E and PMF paths. Records cover 2.4, 5 and 6 GHz on the builds and AP profiles used in those tests |
| WPA2/WPA3 transition mode | Historical hardware evidence | Earlier 2.4 and 5 GHz tests recorded the client selecting SAE with PMF. The December rollback reference was exercised again on 5 GHz |
| OWE | Implemented | The source includes an Enhanced Open (Opportunistic Wireless Encryption) association path. Coverage across bands and AP profiles is pending |
| Country or region selection | Implemented | `mtkcountry` accepts a two-letter country or region code. Use the channels and power permitted locally |
| macOS Wi-Fi menu, scanning and link status | Implemented | Native provides the scan results and association state used by the system Wi-Fi menu through WCL/IO80211 |
| Per-antenna noise and MIMO diagnostic APIs | Not implemented | `getWIFI_NOISE_PER_ANT` and `getMIMO_STATUS` are unavailable. Use link records for spatial-stream data |
| Complete channel-list enumeration | Not implemented | The restricted macOS channel-list interfaces are unavailable |
| AP/hotspot, IBSS and Wi-Fi Direct | Not implemented | Hardware testing has covered infrastructure station mode |
| Wi-Fi sleep and wake | Not implemented | Firmware, queue and association restoration after sleep is pending |
| Wake-on-Wireless, TCP keepalive and WNM offload | Not implemented | The related macOS power and offload interfaces are unavailable |
| Ranging, location services and background scan-cache offload | Not implemented | Ordinary scanning and Native scan-result caching have separate implementations |
| Thermal, power-budget, LQM, dynamic SAR and crash-dump APIs | Not implemented | These optional system diagnostics and platform-management interfaces are unavailable |

[Historical 2.4/5 GHz SAE and transition-mode tests](WPA3-SUB6.md) · [December EHT160 and receive-stall records](FIELD-BASELINE-2026-12.md) · [Earlier HE160 throughput record](SPEED-TEST-6GHZ.md)

## AWDL and AirDrop

| Capability | Status | Evidence and limitations |
|---|---|---|
| `awdl0` registration and IO80211 configuration | Experimental | Native can register the AWDL interface and service some configuration slots |
| Synchronization state and radio dwell | Experimental | Some synchronization state is recorded and echoed. A bounded radio-dwell request is disabled by default after it disrupted infrastructure Wi-Fi in testing |
| AirDrop discovery | Experimental | Some macOS and device combinations showed peer discovery. Results depend on the test environment |
| AWDL radio TX/RX and AirDrop file transfer | Not implemented | `awdlTxSubmission()` completes submissions on the host. AWDL RX does not deliver radio frames and the file-transfer path is incomplete |

## Bluetooth

| Capability | Status | Evidence and limitations |
|---|---|---|
| MT7925/MT6639 USB firmware loading | Historical hardware evidence | MtkBt downloads firmware, sends function-control commands and returns the USB interface to the macOS Bluetooth stack. Controller enumeration was checked after the December rollback |
| Basic pairing and audio | Historical hardware evidence | Earlier results depended on external components such as BlueToolFixup and platform configuration. December checks covered controller enumeration |
| HCI command-order adapter | Passed offline tests | The repository includes deterministic command-order regression tests |
| RX candidate | Experimental | Offline regressions ran successfully. Runtime USB transport integration is pending |
| Runtime HCI interception | Not implemented | The standard loader releases the USB interface after firmware initialization |
| Bluetooth sleep and wake | Not implemented | The existing paths include shutdown and restart resets. Firmware and USB restoration after sleep is pending |

[Bluetooth source and build entry points](../bluetooth/README.md) · [Installation and recovery](INSTALL.md)

## Updating the capability record

Record the source commit, binary UUIDs and SHA-256 values, macOS build, PCI/USB identifiers and AP negotiation data. Throughput reports should include direction, duration, spatial streams, channel width and security mode. Remove personal and site identifiers before sharing logs. [Testing guide](TESTING.md) · [Privacy guide](PRIVACY.md)
