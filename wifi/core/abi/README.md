# IO80211 ABI Headers

These declarations describe the private `IO80211` and Skywalk object layouts used by the matching macOS kernel build.

- Source build: macOS 26.7.1, build `25G241`
- Kernel: `xnu-12377.161.15.700.19~2`
- Primary use: compile the Wi-Fi core and Native front end on x86_64

The generated headers are checked in so builds do not depend on a local kernel-collection dump. They must be regenerated when targeting a kernel build with different class sizes or virtual-table layouts.

Do not edit generated slot tables by hand.
