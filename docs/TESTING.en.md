# Testing guide

[简体中文](TESTING.md) · [Project home](../README.en.md) · [Release process](RELEASE.en.md)

## Offline tests

Run this from the root of a Git checkout or an extracted source archive. Verification works in an archive directory without `.git`.

```sh
make verify
```

Verification covers firmware chunk reconstruction and SHA-256, the source manifest, script syntax, and Wi-Fi and Bluetooth offline regressions. The Wi-Fi tests cover scan receipts, channel grants, EHT and SSID state, and the receive path. Bluetooth tests cover HCI command ordering and RX parsing.

## Build validation

Use Xcode 27.2 with macOS SDK 27.2 for Wi-Fi. Set the actual SDK 26.5 path for Bluetooth.

```sh
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

Record the source commit, Xcode and SDK versions, and each executable's UUID and SHA-256. The field references and the shared build have separate identities. [Build reproducibility](SOURCE-REPRODUCIBILITY.en.md)

## Hardware validation

| Check | Evidence to record |
| --- | --- |
| Boot and recovery | Cold boot, normal reboot, loaded component identities, EFI readback hashes and a usable rollback path. |
| Wi-Fi association | macOS build, AP configuration, channel, width, spatial streams, PHY, security mode and PMF. Record auto-join, band switches and reassociation. |
| Data transfer | Bind the test interface and measure uplink and downlink separately on the LAN. Record duration, throughput, loss, link rate and whether a receive stall crosses channel grant expiry. |
| Bluetooth | USB enumeration, loader identity, controller state, and any pairing or transfer actually tested. |

Hardware validation of the current shared build is pending. The [field report](FIELD-BASELINE-2026-12.md) records historical observations and open checks. Follow the [privacy guidance](PRIVACY.md) when submitting reports.

## Release archive check

Create the `0.2.0-rc.1` source archive from a clean, committed Git checkout.

```sh
make package
```

Verify the archive against the accompanying SHA-256 file. Extract it into an empty directory and run `make verify` from the extracted repository root. [Release process](RELEASE.en.md)
