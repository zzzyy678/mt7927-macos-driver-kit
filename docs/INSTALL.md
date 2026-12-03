# Installation

These source trees produce unsigned kernel extensions for development and testing. No installation is performed by the build scripts.

## Before installing

1. Keep an offline boot path and a known-good EFI backup.
2. Confirm that the intended PCI or USB device is present and correctly mapped.
3. Match the driver to the target macOS kernel build. The native front end includes ABI metadata for specific Tahoe builds; unsupported builds can fail to load or crash.
4. Review the component `Info.plist` and adjust match properties for the target hardware.
5. Do not place credentials, serial numbers, private IP addresses, or personal hostnames in installation notes or issue reports.

## Build

```sh
./tools/verify-source.sh
./tools/build-all.sh
```

Expected local outputs:

- `wifi/core/out/MtkWlan.kext`
- `wifi/native/integrated/out/MtkWlanNative.kext`
- `bluetooth/mtbt-0.2.5-source/out/MtkBt.kext`
- `bluetooth/mtbt-rx-candidate-source/out/MtkBt.kext`

## OpenCore

Copy only the bundles required by the test configuration into the OpenCore kext directory and register them in the kernel configuration. Keep component license and notice files with any distributed binary.

The repository does not supply a complete EFI, platform serialization, secure-boot bypass, or USB map.

## Recovery

If the system does not boot, disable the newly added kernel extensions from an offline ESP, revert to the previous EFI snapshot, or use the offline recovery path established before testing.
