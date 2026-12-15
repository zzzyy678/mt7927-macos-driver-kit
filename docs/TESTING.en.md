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

### 6 GHz receive continuity

1. Pin the loaded Core and Native identities, the join counter, firmware generation, and AP station association time. Keep Ethernet as a separate control. Verify the active 160 MHz link with two spatial streams at both endpoints before loading it.
2. Bind four TCP streams to Wi-Fi. Measure uplink and downlink separately for 20 seconds each. Compare the client's TX rate against AP RX in the same samples. List the traffic direction for every peak.
3. Derive the original grant boundary from firmware observation time plus duration. Start a 90-second downlink about 25 seconds before that boundary. Keep the earliest grant, the renewal timestamp, and the replacement token. Check the full run even when the renewal itself succeeds.
4. Reconcile receiver intervals, interface bytes, driver RX and AP TX. Record full seconds with zero delivery, missing probes on both interfaces and sensor gaps. Reject mixed associations or reloads. A good average cannot clear a zero-throughput interval.
5. For a recovery, distinguish the short visit from the fallback sweep by sequence. Match completion and return to the correct owner. Require two independent advances after completion, a fresh beacon for beacon loss and continued real delivery. An uneventful run leaves recovery unexercised.
6. Keep continuous cooling records throughout the countdown. Check the preceding 30 seconds again before each transfer. If readings are missing or abnormal, stop the load and mark the affected run incomplete. Keep separate verdicts for throughput, reception across the grant boundary and recovery after a stall.

[December 15 results](FIELD-2026-12-15.en.md) · [Historical baseline](FIELD-BASELINE-2026-12.md) · [Privacy guidance](PRIVACY.md)

## Release archive check

Create the `0.2.0-rc.1` source archive from a clean, committed Git checkout.

```sh
make package
```

Verify the archive against the accompanying SHA-256 file. Extract it into an empty directory and run `make verify` from the extracted repository root. [Release process](RELEASE.en.md)
