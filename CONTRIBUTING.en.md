# Contributing

[简体中文](CONTRIBUTING.md) · **English**

## Before submitting

1. Run `make verify`. For driver changes, build with the [documented toolchain](docs/SOURCE-REPRODUCIBILITY.en.md) and include the command, SDK version, executable UUIDs, and SHA-256 hashes.
2. State what was tested. Hardware reports should include the target macOS build, PCI/USB device IDs, OpenCore version, and applicable AP configuration. Label offline-only results accordingly.
3. Redact credentials, serial numbers, private hostnames, network addresses, and raw captures. Retain the original licenses and attribution.

Wi-Fi source lives in `wifi/` and Bluetooth source in `bluetooth/`. Shared tools and release workflows live in `tools/` and `.github/`. Commit messages should explain the behavior change and how it was verified.

## Licensing

Contributors must have the right to submit their changes and distribute them under the terms of the component they modify. [Component licenses and attribution](NOTICE.md)
