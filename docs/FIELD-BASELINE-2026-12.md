# December 2026 MT7927 field baseline

The repository source preserves the Wi-Fi work through the rollback reference `098233C3 / D0128619`. The shared source disables one site-specific TX diagnostic and removes one site-specific Native beacon diagnostic. It builds separately from the field binaries and has not been loaded on the target. [Build identities](SOURCE-REPRODUCIBILITY.md)

## Hardware evidence

| Check | Recorded result |
|---|---|
| 2.4 GHz | WPA2-PSK, HE20, two spatial streams. The baseline completed ordinary network switches to and from 5 GHz. An isolated baseline UDP run had 7 missing probes in one direction, with 218/225 received. |
| 5 GHz | The baseline automatically associated after normal reboot. macOS reported EHT80 and two spatial streams. AP samples confirmed authorized SAE/PMF on a WPA2/WPA3 transition BSS. |
| 6 GHz | On December 10, both Mac and AP confirmed EHT160 with two spatial streams, WPA3-SAE and PMF. LAN TCP was 605.4 Mbps uplink and 633.9 Mbps downlink on the warm retest. The earlier 572.7/429.7 Mbps run included a downlink stall, and one 5→6 GHz selection needed a retry. |
| Recovery | On December 12 the internal EFI rollback pair was read back and a normal reboot loaded both references. Both Ethernet and Wi-Fi reached the gateway. Attached USB devices and the Bluetooth controller enumerated. |
| Bluetooth | The existing MT6639 loader source and separate RX experiment remain available. The field loader had UUID `0732E279-B00F-3404-82FC-660DDDEA2D92`, built with macOS SDK 26.5 and Apple clang `clang-2100.1.1.101`. The newer local compiler builds the loader and RX candidate with different hashes. |

The AP did not show an active 6 GHz BSS in the December 12 read-only checks. A repeatable 6 GHz run at 600 Mbps or more in both directions, with the requested TX PHY rate during load and delivery across actual channel-grant expiry, remains pending.

## Receive stalls and scan experiments

The macOS baseline showed a 2.307-second 5 GHz downlink gap while uplink, Ethernet, association, firmware generation and channel grant remained in place. The RX FIFO overflow counter increased while data-ring progress stopped. RX later resumed on the same association. The stall preceded a nearby ordinary scan, and the causal role of the scan in recovery is unresolved.

A paired scan-reservation build with the reservation disabled started normally and completed 5→2.4→5 GHz switching. A separate Native observation build lost its 5 GHz link after auto-join. A later sample from the same boot showed one firmware reload, with the ordering of the initial loss and reload unknown. Ethernet recovery restored the reference pair. Both experiments remain in the field research records. Native successfully sent scan completions in the sampled window, but those notifications did not carry a request identifier that could tie them to a particular macOS scan consumer.

The [upstream Linux report](https://github.com/jetm/mediatek-mt7927-dkms/issues/112) concerns a different host driver and test setup. Offline IRQ-mask review produced a candidate that separates RX-done bits from the MT7927 TX-completion mask. A full Linux kernel module build, an A/B run with the reported hotspot, and the cause of the Linux receive stall remain unverified.
