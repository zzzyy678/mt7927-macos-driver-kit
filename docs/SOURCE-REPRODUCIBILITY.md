# 构建复现

**简体中文** · [English](SOURCE-REPRODUCIBILITY.en.md) · [仓库首页](../README.md)

## Wi-Fi 与蓝牙构件身份

下表区分实测基准、[RC1 安装包](https://github.com/zzzyy678/mt7927-macos-driver-kit/releases/tag/v0.2.0-rc.1)和本地主线构建。RC1 与主线的 Native 二进制一致。安装时请使用同一次构建的 Core 和 Native。

| 组件 | 实测基准 UUID | RC1 UUID | 主线 UUID |
| --- | --- | --- | --- |
| `MtkWlan` | `098233C3-1FD3-389F-93D4-0BE5D8333E33` | `E345C692-069F-333A-94F7-4538CECA6268` | `D58FB252-23A7-3D4E-AAD7-ACFF75121091` |
| `MtkWlanNative` | `D0128619-0C6C-3396-BCA7-A28A950C597F` | `656520E4-4C36-3874-8F98-6AC73F1E0CC3` | `656520E4-4C36-3874-8F98-6AC73F1E0CC3` |
| `MtkBt` | `0732E279-B00F-3404-82FC-660DDDEA2D92` | `F759C336-BCDE-3086-8000-B2A76E106EBF` | `71A4B78D-13B6-3C54-8B10-9EE4A6C6FE30` |

<details>
<summary>查看完整 SHA-256</summary>

| 构件 | SHA-256 |
| --- | --- |
| 原始 Core | `508949160ce260e61fd8149589d3df456a08fc15116a031b2edf12833a5f085a` |
| 原始 Native | `3c8cf3ab3fb539dada5c545b4d03fb1d2fa700b49ca29591cb194fcd0a86f3cf` |
| RC1 Core | `988244f5cb8e54c0b92e2fa3d2011d3456080a118fdf161b08f05f3a38668249` |
| RC1 / 主线 Native | `0c6ff9eec5c243d8f7394bff55b12657fd7e15b0b47099d906634b4ae0218176` |
| 实测基准 MtkBt | `0a0e0e0c2063e9e2d855739805ad9af517353e565974eaf9d42318ce0dc07aa2` |
| RC1 MtkBt | `8509a83739796b3a74cadc07e09003ab72d5ca0c6c9500f8f4abad6770d0a18b` |
| 主线 Core | `7d8e3c76579345480722028bbbd35877be794f287ad8ce3feade8dd6bc055e64` |
| 主线 MtkBt | `ca2a305cfc017df13e2751f91103b44deebf0c3d93f6cb86dfcefd3285e70874` |

</details>

归档前曾逐字节复建原始实测构件。公开源码禁用了一项现场网关探针诊断，并移除了一项现场 AP 专用的 Native 扫描诊断。主线 Core `D58FB252` 已搭配现场 Native `D0128619` 完成 6 GHz 下行测试。公开版 Native 为 `656520E4`，三个公开组件均已构建并通过离线检查，仍待整套实机验证。 [12 月 15 日现场复验](FIELD-2026-12-15.md)

## 已验证的构建环境

| 对象 | 工具链 |
| --- | --- |
| 当前 Wi-Fi Core、Native | Xcode 27.2（27B52），macOS SDK 27.2，Apple clang `clang-2100.4.1.1` |
| 当前标准蓝牙加载器、RX 实验版 | 同一 Xcode 和 clang，蓝牙组件使用 macOS SDK 26.5 |
| 原实测蓝牙加载器 `0732E279` | macOS SDK 26.5，Apple clang `clang-2100.1.1.101` |

```sh
make verify
BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
```

`make verify` 核对源码清单、重组并核验固件，随后执行 Wi-Fi 扫描、信道授权和两组蓝牙离线回归。构件落在各组件的 `out/`，可用 `dwarfdump --uuid` 和 `shasum -a 256` 核对 Mach-O。[构建与安装路径](INSTALL.md)

## 固件完整性

脚本从仓库已有分块重组固件，并核对以下散列。固件适用其组件的分发条款。[许可与归属](../NOTICE.md)

| 固件 | SHA-256 |
| --- | --- |
| `WIFI_RAM_CODE_MT6639_2_1.bin` | `33529e41d155379c9004fc4fe01aa9461184d8677842c961321905e7aa712e80` |
| `WIFI_MT6639_PATCH_MCU_2_1_hdr.bin` | `672cc36c29f836918a4432ffdb40bea8e726f7782993087c0df2438c409b894d` |
| `BT_RAM_CODE_MT6639_2_1_hdr.bin` | `669c5c99a0c59c85c1285d3d1b8b31915c2d31341a2244f4eddcbfd60ffbbc76` |
| `BT_RAM_CODE_MT7925_1_1_hdr.bin` | `be7c18e37221e277baaef853be3a0ba930138ee879f336ff7b185e79ab09a5c9` |
