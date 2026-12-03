# Capability Declaration

This document defines what the repository claims to implement and what it deliberately does not claim. Status applies to the source in the repository, not to every possible host, firmware, access point, or OpenCore configuration.

## Status definitions

| Status | Meaning |
|---|---|
| Verified | Built and exercised on the recorded development hardware. |
| Implemented | Source and integration paths exist, but validation is incomplete or environment-dependent. |
| Experimental | Available only as an experiment or boot-time opt-in. It is not a supported production feature. |
| Not implemented | The repository has no complete implementation. Relevant macOS interfaces may return `kIOReturnUnsupported`. |
| Out of scope | The repository does not provide this class of capability. |

## Wi-Fi capabilities

| Capability | Status | Declaration |
|---|---|---|
| MT7927 PCIe initialization and firmware load | Verified | The core initializes the supported MT7927/MT6639 PCIe function on the documented macOS x86_64 target. |
| Infrastructure station mode | Verified | Scan, authentication, association, link setup, rejoin, and Ethernet data transport are implemented. |
| 2.4 GHz | Implemented | Channel and join paths exist. Dedicated release-level regression coverage is incomplete. |
| 5 GHz | Verified | 80 MHz operation and secured association have been exercised. Wider 5 GHz operation depends on the AP and firmware. |
| 6 GHz | Verified | Association and data transfer are implemented; the included throughput record is HE160 with WPA3-SAE and PMF. |
| 20, 40, and 80 MHz | Implemented | The bandwidth-selection and fallback paths exist. 80 MHz has hardware evidence; lower widths are not all release-qualified individually. |
| 160 MHz | Verified | A 6 GHz HE160 association/data path has been exercised. Actual width depends on the AP and firmware. |
| 320 MHz | Not implemented | No active 320 MHz or 320 MHz EHT operation is programmed. The project does not claim 6 GHz EHT320. |
| 2x2 MIMO | Verified | The validated 160 MHz records use two spatial streams. |
| HT/VHT/HE | Implemented | Legacy, VHT, and HE capability/rate paths exist. HE160 is the release-qualified mode recorded in the included test evidence. |
| EHT/802.11be | Experimental | EHT association, firmware TLV, observation, and rate-reporting code exists for supported 80/160 MHz profiles. End-to-end EHT behavior is not qualified for every target. |
| EHT puncturing | Not implemented | A punctured subchannel map is not programmed. |
| Multi-link operation (MLO) | Not implemented | Optional EHT MLO fields are not advertised and no multi-link station state machine is present. |
| WPA2-PSK | Verified | CCMP/GCMP WPA2-PSK association and key installation are implemented. |
| WPA3-SAE | Verified | Ordinary SAE H2E and PMF are implemented and have been exercised on the documented hardware. |
| OWE | Implemented | Open-mesh transition and OWE association paths exist. Coverage across all bands and APs is incomplete. |
| Country injection using `mtkcountry` | Implemented | A two-letter country boot argument can drive the regulatory profile. The operator remains responsible for legal channel and power settings. |
| Automatic association and rejoin | Verified | Saved-network association and recovery paths exist for the validated environment. |
| Native macOS Wi-Fi scan/status menu plumbing | Implemented | The native front end provides the WCL/IO80211 scan and link interface needed by the system UI. |
| Wi-Fi noise-per-antenna API | Not implemented | `getWIFI_NOISE_PER_ANT` returns unsupported. Noise figures in system UI can be absent or inaccurate. |
| MIMO diagnostic API | Not implemented | `getMIMO_STATUS` returns unsupported. This does not change the verified 2x2 data path. |
| Full country-channel enumeration APIs | Not implemented | The restricted channel-list getters return unsupported; `mtkcountry` injection remains separate. |
| AP/hotspot mode | Not implemented | `setAP_MODE` returns unsupported. |
| IBSS/ad-hoc mode | Not implemented | `setIBSS_MODE` returns unsupported. |
| Wi-Fi Direct/P2P | Not implemented | The repository does not provide a complete P2P device or session implementation. |
| Wi-Fi sleep/wake recovery | Not implemented | The driver acknowledges power-state messages but does not restore firmware, rings, or association after system sleep. |
| Wake-on-Wireless and TCP keepalive offload | Not implemented | The associated macOS power/offload interfaces return unsupported. |
| Ranging and location services | Not implemented | Ranging capability, start, and authenticate interfaces return unsupported. |
| Background scan cache and WNM offload | Not implemented | These optional host offloads are not implemented. |
| Thermal, power-budget, LQM, dynamic-SAR, and crash-dump APIs | Not implemented | Optional telemetry and platform-management interfaces return unsupported. |

## AWDL and AirDrop

| Capability | Status | Declaration |
|---|---|---|
| `awdl0` creation and IO80211 configuration | Experimental | The native driver can register the AWDL interface and service the supported configuration slots when enabled. |
| AWDL synchronization/state storage | Experimental | Configuration records and bounded state echoing are implemented. |
| AWDL radio-window acquire | Experimental | A bounded ROC dwell exists but is disabled by default because real tests could stall the infrastructure link. |
| AWDL packet TX/RX | Not implemented | `awdlTxSubmission()` completes packets on the host without transmitting them, and the RX submission path does not deliver radio frames. |
| AirDrop discovery interoperability | Experimental | Device discovery has been observed on some macOS versions and device combinations, but parity with Apple hardware is not established. |
| AirDrop file transfer | Not implemented | The host-only AWDL queue does not carry file-transfer traffic. |

AWDL experiments require the relevant boot-time opt-ins and are not part of the safe default configuration.

## Bluetooth capabilities

| Capability | Status | Declaration |
|---|---|---|
| MT7925/MT6639 USB firmware loading | Verified | The loader downloads firmware, sends function-control commands, and releases the USB interface for the system Bluetooth stack. |
| Basic Bluetooth pairing and audio handoff | Verified with external components | Pairing/audio operation has been exercised with BlueToolFixup and the documented platform fixes. Those external components are not included here. |
| Offline HCI command-order adapter | Verified offline | The adapter has deterministic regression coverage. |
| Runtime HCI command interception | Not implemented | The current loader releases the USB interface and has no complete runtime transport integration. |
| Experimental Bluetooth receive path | Experimental | The receiver candidate has offline tests and recorded hardware counters, but is not a general production transport. |
| Bluetooth sleep/wake | Not implemented | Sleep messages are acknowledged without a firmware or USB restore sequence. Power-off and restart reset paths are implemented. |

## Distribution and platform limits

| Capability | Status | Declaration |
|---|---|---|
| x86_64 kext builds | Verified | The documented Mac/Xcode toolchain builds the Wi-Fi and Bluetooth sources. |
| Apple silicon arm64e kexts | Out of scope | Current build scripts target x86_64. |
| Signed and notarized kext distribution | Out of scope | The repository provides source and unsigned development outputs only. |
| OpenCore EFI, ACPI, and USB map generation | Out of scope | Operators must provide and validate their own boot configuration. |
| Automatic hardware or BIOS repair | Out of scope | The repository cannot diagnose or repair USB, fan, power, or firmware defects outside the driver. |
| Performance minimum | Not guaranteed | Link width and throughput depend on radio conditions and AP configuration. The included record is evidence of a run, not a service-level guarantee. |

## Reporting changes

Claims should move status only when a reproducible build and hardware test support the change. A source-only implementation is not labeled verified, and a successful discovery result is not labeled as complete AirDrop support.
