# 测试指南

[English](TESTING.en.md) · [项目首页](../README.md) · [发布流程](RELEASE.md)

## 离线测试

在 Git checkout 或解压后的源码归档根目录执行。校验可在没有 `.git` 的归档目录运行。

```sh
make verify
```

校验涵盖固件分块还原与 SHA-256、源码清单、脚本语法，以及 Wi-Fi／蓝牙离线回归。Wi-Fi 回归涉及扫描回执、信道授权、EHT／SSID 状态与接收路径。蓝牙回归涉及 HCI 命令顺序及 RX 解析。

## 构建验证

使用 Xcode 27.2 和 macOS SDK 27.2 构建 Wi-Fi。为蓝牙指定实际的 SDK 26.5 路径。

```sh
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

记录源码提交、Xcode 和 SDK 版本，以及可执行件的 UUID 和 SHA-256。现场参考件和共享构建各自有独立身份。[构建复现](SOURCE-REPRODUCIBILITY.md)

## 实机验证

| 检查 | 建议记录 |
| --- | --- |
| 启动与恢复 | 冷启动、正常重启、实际加载身份、EFI 读回散列、可用回退路径。 |
| Wi-Fi 关联 | macOS build、AP 配置、信道、带宽、空间流、PHY、加密与 PMF。记录自动关联、切换频段和重新关联。 |
| 数据收发 | 绑定测试接口，在局域网内分别测上下行。记录时长、吞吐、丢包、链路速率，以及停收是否跨越信道授权到期。 |
| 蓝牙 | USB 枚举、加载器身份、控制器状态及实测的配对或传输行为。 |

当前共享构建仍需实机复验。[现场报告](FIELD-BASELINE-2026-12.md)记录了历史结果与未通过的项目。提交报告时请遵循[隐私说明](PRIVACY.md)。

## 发布归档验收

从干净且已提交的 Git checkout 生成 `0.2.0-rc.1` 源码归档。

```sh
make package
```

先用随包的 SHA-256 文件核对归档，再解包到空目录，在展开的仓库根目录执行 `make verify`。[发布流程](RELEASE.md)
