# MT7927 Core Validation Summary

This tree contains the reproducible Wi-Fi core used for the documented 6 GHz EHT160 development build.

The build:

- advertises a 7991-byte maximum MPDU receive capability in the 6 GHz EHT160 association request;
- accepts complete and hardware-split A-MSDU payloads up to the negotiated limit;
- keeps the validated 256-frame in-flight TX policy when firmware grants the existing traffic class;
- preserves the online scan and radio-on-channel recovery paths;
- reproduces UUID `5DE6B768-085A-3824-A021-B5877CF1F6E5` and SHA-256 `1f33607c8b65eace224ec310e95e9c5363dcbca21a359f6077895e58ffc99205`.

The Native front end in `wifi/native` is a separate required component. Hardware load and throughput results are tracked outside the source tree.
