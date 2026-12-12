# Notices

This repository combines independently developed Wi-Fi and Bluetooth components. The root `LICENSE` covers repository-level scripts and documentation. Component source, firmware, and adapted material remain under the licenses declared in their own directories.

## Component licenses

| Path | License |
|---|---|
| `wifi/core` | ISC, with Clear BSD portions and MediaTek firmware terms |
| `wifi/native` | ISC, with Clear BSD portions |
| `bluetooth/mtbt-0.2.5-source` | ISC, with Clear BSD portions and MediaTek firmware terms |
| `bluetooth/mtbt-rx-candidate-source` | ISC, with Clear BSD portions and MediaTek firmware terms |
| `bluetooth/mt6639-hci-order` | ISC |

Every component retains its own `LICENSE`, `LICENSES`, `NOTICE.md`, and source-level attribution where applicable. If these files conflict with the root license, the component-specific files control for that component.

## MediaTek firmware

The firmware chunks accompany the driver source and retain their component terms. See the [Wi-Fi firmware terms](wifi/core/LICENSES/LICENCE.mediatek), the [Bluetooth firmware terms](bluetooth/mtbt-0.2.5-source/LICENSES/LICENCE.mediatek), and the [firmware hashes](docs/SOURCE-REPRODUCIBILITY.en.md#firmware-integrity). Verify provenance and redistribution rights for the exact bytes before distributing them beyond the current repository.

## Upstream projects

Portions of the source are derived from or informed by:

- Linux `mt76`
- Linux `btmtk`
- `itlmt7925` / `MtkBtFw`
- `SimpleMtkBtFw`
- Apple's public and private macOS kernel interfaces used for interoperability

Detailed attribution is retained in the relevant source headers and component notice files.

No trademark rights or patent licenses are granted by this repository.
