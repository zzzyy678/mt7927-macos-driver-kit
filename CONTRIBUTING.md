# 参与贡献

**简体中文** · [English](CONTRIBUTING.en.md)

## 提交前

1. 执行 `make verify`。改动驱动时，用[已记录的工具链](docs/SOURCE-REPRODUCIBILITY.md)完成构建并附上命令、SDK 版本、构件 UUID 与 SHA-256。
2. 说明测试范围。实机报告应包含目标 macOS 构建号、PCI/USB 设备 ID、OpenCore 版本和适用的 AP 配置。仅运行离线测试时，注明范围。
3. 清理日志中的凭据、序列号、私人主机名、网络地址及原始抓包。保留原代码的许可与署名。

Wi-Fi 代码在 `wifi/`，蓝牙代码在 `bluetooth/`，共用工具和发布流水线在 `tools/` 与 `.github/`。提交描述请注明行为变化和可复验结果。

## 许可

贡献者应有权提交相关内容，并可按修改组件的现有条款分发。[组件许可与归属](NOTICE.md)
