# MT6639 蓝牙接收 A/B 实测候选

`MtkBt.kext/Contents/MacOS/MtkBt` 为 x86_64 MH_KEXT_BUNDLE，1,196,872 字节，SHA-256 `80a8543be10b6936fcc9ba04c903200d1e5f5280feb7c7159faf4bd52a1861e8`，LC_UUID `34DB8014-C32E-3F28-AA7C-777765EF4E3D`。Info.plist 与基准逐字节相同，版本仍为 0.2.5，SHA-256 `82beb4b9827400e30ee76d904033753c90fe170096f9f85c19cc747f6b5174bc`。MT6639 固件 688,341 字节，SHA-256 `669c5c99a0c59c85c1285d3d1b8b31915c2d31341a2244f4eddcbfd60ffbbc76`。原机 SDK 26.5、Apple clang 21.0.0、原版构建脚本。链接时有关 libkmod 部署目标的两条提示与基准相同。

## 实机判读

启动标识为 `MtkBtFieldBuild=20261128.rx1`。独占 USB 接口且全新加载五节固件后，驱动先提交 HCI Reset，收到成功回复后设置试验专用的主事件掩码及 LE 掩码。主事件掩码打开 LE Meta，保留 Command Complete、Status。两组 LE 掩码均打开 Scan Timeout。主动发送端使用专用服务 UUID `23B365AF-0DA9-4559-8D98-C7A14E3EF7A2`，接收端使用公共地址、LE 1M 被动扫描、接受所有设备、关闭重复过滤，扫描间隔和窗口均为 30 ms。两次测量各 1.8 秒，每次扫描由控制器硬限 2 秒，窗口之间有实际停扫回执与 80 ms 排空间隔。

A 的扩展广告报告位为零。B 的辅助请求由随附的 `Mt6639HciOrder.hpp` 规划，并把实际中断端点的 Command Complete 原样传回状态机；下一条扩展扫描启用命令必须等待掩码写成功。两组掩码按 HCI 线上字节顺序分别为 `00 00 01 00 00 00 00 00` 和 `00 10 01 00 00 00 00 00`。此次没有广播、预建广播集或修改系统的运行期设置。

`MtkBtFieldTrace` 含各条命令实际状态，最后一项是归还控制器前的 Reset。命令返回负值表示没有可确认的成功回复，-1 为完成超时，-2 为 USB 失败或短写，-3 为超时/停止/无额度，-4 为传输已封闭。丢失回复后禁止继续发送，控制器扫描时限独立有效。

`MtkBtRxA` 和 `MtkBtRxB` 分别记录两个窗口的计数。`matched` 只接受完整扩展广播报告中结构合法的 AD 类型 0x07，且列表包含专用 UUID。`other` 为完整但不匹配，`incomplete/truncated/reserved` 为报告数据状态，`badAD/badEvent` 为畸形输入。每个报告单独计数，同一设备可以多次出现。RSSI 只记录匹配报告的范围，`rssiN=0` 时忽略最小和最大值。`MtkBtRxOutsideEvents` 统计窗口外的扩展广告事件。日志和属性不保存对端地址或广播内容。

阳性判读应同时查看 `MtkBtRxWindowACompleted`、`MtkBtRxWindowBCompleted`、`MtkBtRxFinalReset`，并核对真实的 `maskB(2001)=0` 与 `onB(2042)=0`。A 零、B 有专用 UUID 可验证板上掩码与空口接收之间的关系。B 只有其他广播时，只能确认接收了附近广播。本候选的控制器状态在交还系统前复位。

## 离线验证

`test_rx.cpp` 检查命令顺序、两组完整掩码、真实回复归属、失败及超时收尾，以及跨 USB 读的事件重组、多报告、错误及截断数据过滤和 RSSI 范围。arm64 ASan/UBSan 与 x86_64 优化构建均通过。两项检查都只操作离线输入。

```sh
clang++ -std=c++11 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined test_rx.cpp -o /tmp/mt6639-rx-check
/tmp/mt6639-rx-check
```
