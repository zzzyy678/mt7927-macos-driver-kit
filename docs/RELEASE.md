# 发布流程

**简体中文** · [English](RELEASE.en.md) · [仓库首页](../README.md)

## 当前准备版本

**0.2.0-rc.1 · 源码预览**。源码校验和本地构建可用。当前构件仍待硬件复验，已有的 6 GHz EHT160 结果来自[原始实测构件](FIELD-BASELINE-2026-12.md)。[中英发布说明](releases/v0.2.0-rc.1.md)

## 核对源码和归档

1. 确认 `VERSION`、两版更新日志和双语发布说明对应同一提交。
2. 更新清单，执行离线校验和完整构建。把 `BT_SDK_ROOT` 替换为本机的蓝牙 SDK 路径。

   ```sh
   make manifest
   make verify
   BT_SDK_ROOT=/path/to/MacOSX26.5.sdk make build
   ```

3. 提交预览内容后，在干净的 Git 工作区执行 `make package`。归档来自该提交，输出放在 `dist/`。
4. 核对归档校验和，并从一个新目录解包。GitHub CI 同时验证 Git 工作区和解包后的源码。

   ```sh
   version=$(cat VERSION)
   archive="mt7927-macos-driver-kit-$version.tar.gz"
   (cd dist && shasum -a 256 -c "$archive.sha256")
   review_dir=$(mktemp -d)
   tar -xzf "dist/$archive" -C "$review_dir"
   make -C "$review_dir/mt7927-macos-driver-kit-$version" verify
   ```

## 创建 GitHub 草稿

确认候选提交的源码与解包校验通过后，再创建对应标签。推送所选标签会触发源码归档和校验，随后生成 GitHub Release 草稿。带预发布后缀的版本会标记为预发布。维护者可在草稿中核对说明和附件后决定发布时间。

```sh
tag="v$(cat VERSION)"
git tag -a "$tag" -m "MT7927 / MT6639 Driver Kit $tag"
git push origin "refs/tags/$tag"
```

## 分发内容

归档包含驱动源码、构建工具、文档、许可声明和仓库已有的固件分块。编译后的 kext、EFI、调试文件和现场日志留在测试环境。对外分发前，应将构件哈希与[固件来源及条款](../NOTICE.md)一起核对。旧提交中曾含现场网络标识，公开现有 Git 历史与分发已清理源码归档是两项独立操作。
