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
- reproduces UUID `F0F9D612-A206-3679-8878-67357A8FE026` and SHA-256 `21e40f27645019e8afc36e494980b07d77e2f97d89a5d1197ee1d4d94fed297e`.

The Native front end in `wifi/native` is a separate required component. Hardware load and throughput results are tracked outside the source tree.
