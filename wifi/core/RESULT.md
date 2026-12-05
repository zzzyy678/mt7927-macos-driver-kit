# MT7927 Core Validation Summary

This tree contains the reproducible Wi-Fi core used for the documented 6 GHz EHT160 development build.

The build:

- advertises a 7991-byte maximum MPDU receive capability in the 6 GHz EHT160 association request;
- accepts complete and hardware-split A-MSDU payloads up to the negotiated limit;
- keeps the validated 256-frame in-flight TX policy when firmware grants the existing traffic class;
- preserves the online scan and radio-on-channel recovery paths;
- supports WPA3-SAE and WPA2/WPA3 transition profiles on 2.4 and 5 GHz while retaining the verified 6 GHz path;
- reproduces UUID `91662D01-FA3D-3841-812F-59D13BF5A4FE` and SHA-256 `f424e96359662ab38b4a2d433907a06ee5d78e4fbf372a57217c3a87cfdbcf92`.

The Native front end in `wifi/native` is a separate required component. Hardware load and throughput results are tracked outside the source tree.
