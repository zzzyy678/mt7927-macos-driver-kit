# 6 GHz Bidirectional Throughput Record

This document records an earlier HE160 test. See the [December EHT160 field results](FIELD-BASELINE-2026-12.md#hardware-evidence) for the later Wi-Fi 7 measurements.

This record is historical test evidence, not a minimum-performance guarantee.

## Link

| Item | Result |
|---|---|
| SSID | redacted |
| Channel | 97 |
| Primary frequency | 6435 MHz |
| Width | 160 MHz |
| Center frequency | 6505 MHz |
| Target mode | HE160, two spatial streams |
| Security | WPA3-SAE with PMF required |
| AP state | authorized, authenticated, associated, MFP enabled |
| Target address | redacted |

The AP and target remained at 160 MHz before and after the transfer and stayed on the same BSSID and association.

## Transfer

The test used four TCP streams bound to the Wi-Fi interface for 15 seconds per direction.

| Direction | Receiver throughput | Bytes |
|---|---:|---:|
| Downlink | 521.055 Mbit/s | 977,010,688 |
| Uplink | 527.577 Mbit/s | 989,855,744 |

Post-test airtime readings:

- Downlink: HE-MCS 10, two streams, 2161.3 Mbit/s
- Uplink: HE-MCS 9, two streams, 1921.5 Mbit/s
- Signal: -49 dBm

The test confirmed real bidirectional TCP traffic at 160 MHz. It did not reach the project's 600 Mbit/s target in this run.

## Reproduction guidance

Publish only sanitized summaries from private test environments. Replace network names and addresses, and include channel, width, security mode, negotiated rates, transfer duration, stream count, and the exact source revision.
