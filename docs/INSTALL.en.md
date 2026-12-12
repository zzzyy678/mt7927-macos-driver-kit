# Build and install

[简体中文](INSTALL.md) · [Project home](../README.en.md) · [Compatibility](COMPATIBILITY.en.md)

This repository provides a source preview. The shared build has passed local compilation and offline tests. Hardware validation is pending. Prepare independent recovery media and a known-bootable EFI backup before installation.

## 1. Build

The tested Wi-Fi toolchain is Xcode 27.2 (27B52), macOS SDK 27.2 and Python 3. Bluetooth uses macOS SDK 26.5. Check the selected Xcode and SDK, then run the following commands from the repository root. Replace the example path with the SDK's actual location.

```sh
xcodebuild -version
xcrun --sdk macosx --show-sdk-version

make verify
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

The build scripts verify and restore the firmware and produce unsigned, unnotarized x86_64 kernel extensions under each component's `out/` directory. An Apple silicon Mac can build the project. The resulting extensions target Intel x86_64 Macs. The build step leaves the extensions in the output directories. [Build identities and reproducibility](SOURCE-REPRODUCIBILITY.en.md)

| Purpose | Build output |
| --- | --- |
| Wi-Fi Core | `wifi/core/out/MtkWlan.kext` |
| Wi-Fi Native | `wifi/native/integrated/out/MtkWlanNative.kext` |
| Standard Bluetooth firmware loader | `bluetooth/mtbt-0.2.5-source/out/MtkBt.kext` |
| Bluetooth RX experiment | `bluetooth/mtbt-rx-candidate-source/out/MtkBt.kext` |

## 2. Prepare the OpenCore test configuration

1. Record `sw_vers -buildVersion`, the OpenCore version and the PCIe and USB device IDs on the target. Check that the Wi-Fi Native ABI entry applies and that the Bluetooth USB interface enumerates. Use each component's `Info.plist` to check its device matching criteria. [Compatibility](COMPATIBILITY.en.md)
2. Copy the Wi-Fi Core and Native from one build to `EFI/OC/Kexts/` on the test EFI. Under `Kernel → Add`, place Core before Native. Check the directory name, `BundlePath`, `ExecutablePath` and `PlistPath`.
3. Use the standard loader first when testing Bluetooth. Both MtkBt variants use `org.watchthelight.MtkBt`. Enable only one at a time.
4. Read both Wi-Fi executables back after writing them and check their SHA-256 hashes. Confirm that the recovery media and backup are ready, then use a normal reboot. After booting, use `kmutil showloaded` to check the loaded components and follow the [testing guide](TESTING.en.md) for association and data transfer.

The archive includes driver source, build tools and verified firmware chunks. The test environment supplies its own EFI, OpenCore configuration, USB mapping, and platform serialization. Follow any signing requirements of the target environment.

## 3. Recover

If the new configuration fails to boot or networking stops working, boot with the prepared offline recovery media, mount the target's EFI system partition and restore the known-bootable backup. Reboot normally and verify the loaded Wi-Fi Core and Native identities, network access and the relevant USB devices. [Historical rollback record](FIELD-BASELINE-2026-12.md)
