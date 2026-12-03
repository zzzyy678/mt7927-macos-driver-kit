# Testing

## Offline validation

```sh
./tools/verify-source.sh
```

This performs:

- firmware chunk reconstruction and SHA-256 verification
- full source-manifest verification
- Python syntax checks
- Native receive-budget replay
- Bluetooth HCI-order regression
- Bluetooth receive-path regression
- shell syntax checks

## Build validation

```sh
./tools/build-all.sh
```

Record the Xcode version, SDK path, target macOS build, bundle UUIDs, and executable SHA-256 values.

## Hardware validation

At minimum, record:

- cold boot and warm reboot results
- driver load state
- PCI/USB identity
- association and disassociation behavior
- security mode and PMF state
- negotiated channel, width, and spatial streams
- sustained bidirectional TCP throughput
- sleep, wake, and recovery behavior when supported

Use a dedicated test access point and avoid publishing its passwords or identifying network details.
