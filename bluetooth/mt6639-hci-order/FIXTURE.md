# Sanitized HCI Observations

The offline regression models the following controller behavior:

- Advertising-set handles 0 and 2 first returned status `0x42` for `0x2035`.
- Handle 0 succeeded on the next `0x2036` attempt.
- Enabling set 0 with `0x2039` returned `0x12` in the captured sequence.
- Handle 3 accepted parameters, set an address, and then enabled successfully.
- A host `0x2001` cleared LE event-mask bit 12.
- Later `0x2041` and `0x2042` commands completed successfully.

The tests use synthetic addresses and event-mask bytes. They verify ordering, reply ownership, retry state, reset behavior, and failure cleanup without retaining a device address or packet payload.
