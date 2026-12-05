# MT7927 Core Validation Summary

This tree contains the reproducible Wi-Fi core used for the documented 6 GHz EHT160 development build.

The build:

- advertises a 7991-byte maximum MPDU receive capability in the 6 GHz EHT160 association request;
- accepts complete and hardware-split A-MSDU payloads up to the negotiated limit;
- keeps the validated 256-frame in-flight TX policy when firmware grants the existing traffic class;
- preserves the online scan and radio-on-channel recovery paths;
- accepts valid firmware scan completions independently of the diagnostic channel count, preventing repeated full sweeps after the RF2 prefix is reported;
- retains cached BSS entries for five minutes so RF5 results remain visible while an RF3 station owns the shared band-1 radio;
- supports WPA3-SAE and WPA2/WPA3 transition profiles on 2.4 and 5 GHz while retaining the verified 6 GHz path;
- reproduces UUID `53E049D2-405C-33F9-BFD2-AF60FD08DB89` and SHA-256 `530d58e97d1c8ff25e17da7a29223d3d73b80f81a74ebbaf1791d97e5afe689c`.

The Native front end in `wifi/native` is a separate required component. Hardware load and throughput results are tracked outside the source tree.
