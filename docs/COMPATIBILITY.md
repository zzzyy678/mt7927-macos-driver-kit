# Compatibility

## Verified development target

- Architecture: x86_64
- macOS family: Tahoe 26
- Wi-Fi core: MT7927
- Wi-Fi native ABI metadata: builds `25G241` and `25G332`
- Bluetooth controller: MT6639/MT7925 USB function
- Wi-Fi security tested: WPA2, WPA3-SAE with PMF on 2.4, 5, and 6 GHz, and WPA2/WPA3 transition mode on 2.4 and 5 GHz
- Bandwidth coverage in the source: 20, 40, 80, and 160 MHz

## Status

| Area | Status |
|---|---|
| Wi-Fi core build | verified |
| Wi-Fi native build | verified |
| EHT/802.11be cold-boot association | verified, macOS reports 802.11be |
| Bluetooth loader build | verified |
| Bluetooth receive candidate offline tests | verified |
| Bluetooth runtime HCI-order integration | experimental |
| Apple silicon | unsupported by the current build scripts |
| Signed or notarized distribution | not provided |

Compatibility depends on the kernel build, firmware, PCI/USB topology, access-point behavior, country policy, and OpenCore configuration. Hardware reports should state all of those details.

The precise implemented, verified, experimental, and unsupported feature list is maintained in [CAPABILITIES.md](CAPABILITIES.md).
