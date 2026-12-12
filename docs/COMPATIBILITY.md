# 兼容性

[English](COMPATIBILITY.en.md) · [项目首页](../README.md) · [构建与安装](INSTALL.md)

## 构建环境与运行环境

| 项目 | 当前边界 |
| --- | --- |
| 构建机 | 本次在 Apple 芯片 Mac 上使用 Xcode 27.2（27B52）完成本地重建。 |
| 运行架构 | 构建脚本生成 x86_64 内核扩展，运行目标为 Intel x86_64。 |
| 构建 SDK | Wi-Fi 使用 macOS SDK 27.2，蓝牙使用 macOS SDK 26.5。 |
| 历史实测环境 | MT7927 Wi-Fi、MT6639 蓝牙和 macOS Tahoe 26 x86_64。实测结果关联到当时的具体组件身份。 |
| Wi-Fi Native ABI | 私有 ABI 头文件来自 macOS 26.7.1 `25G241`，Native `Info.plist` 提供 `25G241` 和 `25G332` 两项运行时元数据。 |
| 设备匹配 | 以各组件 `Info.plist` 中的 PCIe／USB 匹配条件为准。相同芯片的不同板卡仍需分别核对枚举、USB 映射和 OpenCore 配置。 |

Native 在运行时检查内核版本和关键类大小。通过 ABI 检查只说明满足该组件的加载条件。它不能替代某个 macOS build 上的启动、连网和流量验证。[Native ABI 说明](../wifi/native/abi/README.md)

## 硬件证据与待验收项

| 组件或能力 | 已有证据与边界 |
| --- | --- |
| 当前共享构建 | 本地重建和离线测试通过，待实机复验。 |
| 2.4 GHz | 历史基准验证了 WPA2-PSK、HE20 双流。 |
| 5 GHz | 历史基准验证了 EHT80 双流，并在 WPA2/WPA3 混合模式 AP 上协商到 SAE 与 PMF。 |
| 6 GHz | 历史基准验证了 EHT160 双流与 WPA3-SAE/PMF。重复达到双向 600 Mbps 与跨信道授权到期的持续收包仍待验收。 |
| 蓝牙 | 标准加载器曾完成固件加载并枚举控制器。RX 候选与独立 HCI 命令排序组件属于实验工作，硬件记录以对应构件为准。 |

带宽路径、加密模式、AWDL 及其他功能详见[能力矩阵](CAPABILITIES.md)。实测记录和构件身份分别见[现场报告](FIELD-BASELINE-2026-12.md)与[构建复现](SOURCE-REPRODUCIBILITY.md)。
