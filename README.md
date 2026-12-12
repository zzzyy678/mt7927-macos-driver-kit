# MT7927 / MT6639 macOS 驱动

**简体中文** · [English](README.en.md)

[![源码校验](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml/badge.svg?branch=field%2F2026-12-12-baseline)](https://github.com/zzzyy678/mt7927-macos-driver-kit/actions/workflows/ci.yml)
[![许可与声明](https://img.shields.io/badge/License-ISC%20%2B%20component%20terms-blue.svg)](NOTICE.md)

适用于 **x86_64 macOS** 的 MediaTek MT7927 Wi-Fi 7 与 MT6639 / MT7925 蓝牙驱动源码。Wi-Fi 由底层 Core 和接入 macOS Wi-Fi 系统的 Native 组件组成。

> **0.2.0-rc.1 · 源码预览**
>
> 本分支可在本地构建并运行离线测试。当前源码移除了两项绑定现场网络的诊断，生成的构件有新的 UUID 和哈希，仍待实机复验。下表记录的是原实测构件的结果。[构建身份](docs/SOURCE-REPRODUCIBILITY.md)

## 实机记录

| 频段 | 已观察到的链路 | 安全模式 |
| --- | --- | --- |
| **2.4 GHz** | HE20，双流 | WPA2-PSK |
| **5 GHz** | EHT80，双流，重启后自动关联 | 混合模式 AP 上协商 WPA3-SAE，启用 PMF |
| **6 GHz** | EHT160，双流，macOS 与 AP 两端核对 | WPA3-SAE，启用 PMF |

6 GHz 暖态内网 TCP 测得 **605.4 Mbps 上行、633.9 Mbps 下行**。同版首轮为 572.7 / 429.7 Mbps，并有一次停收，后续一次选网需要重试。持续双向 600 Mbps、负载下 TX PHY 及跨实际信道授权到期仍待复验。Linux 上游 #112 单独跟踪。[完整实测记录](docs/FIELD-BASELINE-2026-12.md)

蓝牙实测覆盖固件加载和控制器枚举。蓝牙 RX、AWDL 和 AirDrop 发现仍属实验，AirDrop 文件传输、320 MHz、MLO 和休眠唤醒恢复未提供。[完整能力表](docs/CAPABILITIES.md)

## 构建

构建需要 Git、Python 3 和 Xcode。已验证的组合是 **Wi-Fi 使用 macOS SDK 27.2，蓝牙使用 macOS SDK 26.5**。预编译 kext 可从 [Releases](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases) 获取。自行构建可按下方命令检出候选分支。将变量改为本机的 26.5 SDK 路径。

```sh
git clone --branch field/2026-12-12-baseline https://github.com/zzzyy678/mt7927-macos-driver-kit.git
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

## 文档与反馈

| 要找的内容 | 文档 |
| --- | --- |
| 硬件、系统版本与 ABI | [兼容性](docs/COMPATIBILITY.md) |
| 实现、实验与待验收能力 | [能力表](docs/CAPABILITIES.md) |
| 构件 UUID、SHA-256 与离线测试 | [构建身份](docs/SOURCE-REPRODUCIBILITY.md) · [测试指南](docs/TESTING.md) |
| 更新内容和发布流程 | [更新日志](CHANGELOG.md) · [发布流程](docs/RELEASE.md) |

[提交兼容性报告](https://github.com/zzzyy678/mt7927-macos-driver-kit/issues/new/choose)前，请记录源码提交、macOS 构建号、设备 ID 和脱敏日志。安全问题请走[私下报告渠道](SECURITY.md)。项目脚本和文档采用 ISC 许可，各组件及固件适用各自条款。[许可与归属](NOTICE.md)
