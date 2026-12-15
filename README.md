# MT7927 / MT6639 macOS 驱动

**简体中文** · [English](README.en.md)

[![源码校验](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![许可与声明](https://img.shields.io/badge/License-ISC%20%2B%20component%20terms-blue.svg)](NOTICE.md)

适用于 **x86_64 macOS** 的 MediaTek MT7927 Wi-Fi 7 与 MT6639 / MT7925 蓝牙驱动源码。Wi-Fi 由底层 Core 和接入 macOS Wi-Fi 系统的 Native 组件组成。

> **主线源码 · [预发布版 0.2.0-rc.1](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases/tag/v0.2.0-rc.1)**
>
> [主线改动](CHANGELOG.md#未发布--main)包括限制部分扫描的等待时间、恢复 5 GHz SAE 工作信道和加强收包检查。[12 月 15 日实测与待验项目](docs/FIELD-2026-12-15.md)
>
> 主线 Core `C044BE23` 已搭配现场 Native `D0128619` 和蓝牙加载器 `0732E279` 启动。公开三件套已通过本地构建和离线测试，整套实机验证仍待完成。[构建身份](docs/SOURCE-REPRODUCIBILITY.md)

## 能力与验证

| 能力 | 状态 | 实现与证据 |
| --- | --- | --- |
| **2.4 GHz** | 现场组合实测 | HE20 双流，使用 WPA2-PSK。低负载探测收到 176/192。 |
| **5 GHz** | 现场组合实测 | EHT80 双流，重启后自动关联。在 WPA2/WPA3 混合模式 AP 上选用 SAE 并启用 PMF。从 2.4 GHz 切回约需 24 秒。 |
| **6 GHz** | 现场组合实测 | **Wi-Fi 7 EHT160 双流**，macOS 和 AP 两端均确认链路，使用 WPA3-SAE 和 PMF。四次内网测试中有三次双向均达到 600 Mbps。 |
| 信道带宽与 PHY | 已实现 | 支持 20、40、80、160 MHz 的选择和回退，以及 HT、VHT、HE 和 EHT 链路状态。40 MHz 单项实机验收待补。 |
| WPA2、WPA3 与混合模式 | 历史实测 | WPA3-SAE 覆盖三个频段。2.4 和 5 GHz 另有混合模式下选用 SAE 和 PMF 的记录。[2.4 / 5 GHz 验证](docs/WPA3-SUB6.md) |
| OWE 与国家或地区配置 | 已实现 | 支持 Enhanced Open 关联路径，`mtkcountry` 接受两字母国家或地区代码。 |
| macOS 原生 Wi-Fi | 已实现 | 系统 Wi-Fi 菜单可扫描和选择网络，并显示关联状态与当前 PHY 模式。 |
| 蓝牙固件加载与枚举 | 历史实测 | `MtkBt` 加载固件并将 USB 接口交还系统。已有 MT6639 枚举记录。本次复验曾短暂报告关闭，随后自行恢复。 |
| AWDL、AirDrop 发现与蓝牙 RX | 实验 | 有 AWDL 接口和部分设备发现记录。蓝牙 RX 候选已通过离线测试，运行时传输仍待验证。 |
| 320 MHz、EHT 打孔、MLO、AirDrop 文件传输、Wi-Fi 和蓝牙睡眠唤醒恢复 | 未实现 | 详见完整能力表。 |

**6 GHz EHT160 内网首测**使用 Core `C044BE23` 和现场 Native，每方向 20 秒，**上行 672.6 Mbps、下行 881.6 Mbps**。一次切回后下行仅 597.5 Mbps。同一关联下 90 秒下行平均 615.7 Mbps，回访工作信道后持续收包，双向复测 622.3／616.6 Mbps。2.4 GHz 丢包、切换延迟和扫描遗漏仍待修复。[实机复验与限制](docs/FIELD-2026-12-15.md) · [历史记录](docs/FIELD-BASELINE-2026-12.md) · [完整能力表](docs/CAPABILITIES.md)

Linux 上游的 MT7927 停收问题单独跟踪。[Linux 工单 #112](https://github.com/jetm/mediatek-mt7927-dkms/issues/112)

## 构建

构建需要 Git、Python 3 和 Xcode。已验证的组合是 **Wi-Fi 使用 macOS SDK 27.2，蓝牙使用 macOS SDK 26.5**。预编译 kext 可从 [Releases](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases) 获取。自行构建可按下方命令检出主线。将变量改为本机的 26.5 SDK 路径。

```sh
git clone https://github.com/zzzyy678/mt7927-macos-driver-kit.git
cd mt7927-macos-driver-kit
make verify
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

| 组件 | 源码 | 本地构件 |
| --- | --- | --- |
| Wi-Fi Core | [`wifi/core`](wifi/core) | `wifi/core/out/MtkWlan.kext` |
| Wi-Fi Native | [`wifi/native`](wifi/native) | `wifi/native/integrated/out/MtkWlanNative.kext` |
| 蓝牙固件加载器 | [`bluetooth/mtbt-0.2.5-source`](bluetooth/mtbt-0.2.5-source) | `bluetooth/mtbt-0.2.5-source/out/MtkBt.kext` |

构建过程只生成本地文件。安装前请核对目标 macOS ABI、PCI/USB 匹配、OpenCore 配置和离线回退路径。蓝牙实验构件与标准加载器共用 bundle ID，每次只选用一个。[安装与恢复](docs/INSTALL.md)

## 上游项目

- **qqwqtzd 的 MT7927 macOS 移植**是本项目早期开发的实机基线。[总装与移植记录](https://github.com/qqwqtzd/mt7927-hackintosh) · [Wi-Fi Core 分支](https://github.com/qqwqtzd/WTLMtkWireless/tree/mt7927-port) · [Wi-Fi Native 0.4.15 源码参考](https://github.com/qqwqtzd/WTLWifiMenu/commit/d23f0ddb7800bd43ef98132a5e68df4ed605dbc9) · [蓝牙加载器分支](https://github.com/qqwqtzd/WTLMtkBluetooth/tree/mt7927-port)
- **WatchTheLight Labs** 开发了基础的 macOS 驱动组件。[WTLWireless](https://github.com/watchthelight-labs/WTLWireless) · [WTLWifiMenu](https://github.com/watchthelight-labs/WTLWifiMenu) · [WTLMtkBluetooth](https://github.com/watchthelight-labs/WTLMtkBluetooth)
- **Linux 驱动参考**包括 MediaTek 无线和蓝牙驱动。其他代码来源与各组件许可见项目声明。[mt76](https://github.com/torvalds/linux/tree/master/drivers/net/wireless/mediatek/mt76) · [btmtk](https://github.com/torvalds/linux/blob/master/drivers/bluetooth/btmtk.c) · [许可与归属](NOTICE.md)

## 文档与反馈

| 要找的内容 | 文档 |
| --- | --- |
| 硬件、系统版本与 ABI | [兼容性](docs/COMPATIBILITY.md) |
| 实现、实验与待验收能力 | [能力表](docs/CAPABILITIES.md) |
| 构件 UUID、SHA-256 与离线测试 | [构建身份](docs/SOURCE-REPRODUCIBILITY.md) · [测试指南](docs/TESTING.md) |
| 更新内容和发布流程 | [更新日志](CHANGELOG.md) · [发布流程](docs/RELEASE.md) |

[提交兼容性报告](https://github.com/zzzyy678/mt7927-macos-driver-kit/issues/new/choose)前，请记录源码提交、macOS 构建号、设备 ID 和脱敏日志。安全问题请走[私下报告渠道](SECURITY.md)。项目脚本和文档采用 ISC 许可，各组件及固件适用各自条款。[许可与归属](NOTICE.md)
