# 构建与安装

[English](INSTALL.en.md) · [项目首页](../README.md) · [兼容性](COMPATIBILITY.md)

本仓库提供源码预览。本次共享构建已完成本地编译和离线测试，仍待实机复验。安装前请准备可独立启动的恢复介质和已验证可启动的 EFI 备份。

## 1. 构建

已验证的 Wi-Fi 工具链为 Xcode 27.2（27B52）、macOS SDK 27.2 和 Python 3。蓝牙构建使用 macOS SDK 26.5。先确认命令行选中的 Xcode 和 SDK，然后在仓库根目录执行以下命令。把示例路径替换为本机 SDK 的实际位置。

```sh
xcodebuild -version
xcrun --sdk macosx --show-sdk-version

make verify
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

构建脚本会校验并还原固件，在各组件的 `out/` 中生成未签名、未经公证的 x86_64 内核扩展。Apple 芯片 Mac 可用作构建机，产物仍用于 Intel x86_64 目标机。构建步骤不安装内核扩展。[构建身份与复现说明](SOURCE-REPRODUCIBILITY.md)

| 用途 | 构建产物 |
| --- | --- |
| Wi-Fi Core | `wifi/core/out/MtkWlan.kext` |
| Wi-Fi Native | `wifi/native/integrated/out/MtkWlanNative.kext` |
| 标准蓝牙固件加载器 | `bluetooth/mtbt-0.2.5-source/out/MtkBt.kext` |
| 蓝牙 RX 实验 | `bluetooth/mtbt-rx-candidate-source/out/MtkBt.kext` |

## 2. 准备 OpenCore 测试配置

1. 在目标机记录 `sw_vers -buildVersion`、OpenCore 版本及 PCIe／USB 设备标识。确认 Wi-Fi Native 的 ABI 条目适用，蓝牙 USB 接口可枚举。对照各组件的 `Info.plist` 检查设备匹配条件。[兼容性](COMPATIBILITY.md)
2. 将同一次构建的 Wi-Fi Core 和 Native 一起复制到测试 EFI 的 `EFI/OC/Kexts/`，并在 `Kernel → Add` 中让 Core 排在 Native 前面。检查目录名、`BundlePath`、`ExecutablePath` 与 `PlistPath`。
3. 测试蓝牙时优先选标准加载器。两份 MtkBt 共用 `org.watchthelight.MtkBt`，一次仅启用其中一个。
4. 写入后读回两份 Wi-Fi 可执行件并核对 SHA-256，确认恢复介质和备份可用，再正常重启。启动后用 `kmutil showloaded` 检查实际载入的组件，随后按[测试指南](TESTING.md)验证关联及数据收发。

源码包提供驱动源码、构建工具和经校验的固件分块。完整 EFI、OpenCore、USB 映射及主机序列信息由测试环境自行提供。签名按目标环境要求处理。

## 3. 恢复

若新配置无法启动或网络功能异常，请从预先准备的离线启动介质启动，挂载目标系统的 EFI 分区并恢复可启动的备份。正常重启后核对 Wi-Fi Core 与 Native 的实际载入身份，并确认网络与相关 USB 设备恢复。[历史回退记录](FIELD-BASELINE-2026-12.md)
