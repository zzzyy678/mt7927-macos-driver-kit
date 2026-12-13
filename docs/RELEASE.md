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

## 发布 kext

确认候选提交的源码与解包校验通过后，再创建对应标签。标签流水线核对版本与源码。从同一提交的干净工作区在 macOS 上构建，然后执行 `make package-kexts`。它会把 `MtkWlan.kext`、`MtkWlanNative.kext` 和标准版 `MtkBt.kext` 打入同一个 ZIP，并在 `dist/` 生成本地 SHA-256 文件。许可证和声明位于各 kext 的 `Contents/Resources`。已签名的 kext 必须在签名前包含这些文件，打包时会验证原签名。

```sh
make package-kexts
archive="mt7927-macos-driver-kit-$(cat VERSION)-kexts.zip"
(cd dist && shasum -a 256 -c "$archive.sha256")
```

重新打包同一版本时，用 `KEXT_DIST_DIR` 指向新的输出目录。Release 仅上传 kext ZIP，在说明中记录其 SHA-256。构件路径和加载顺序见[构建与安装](INSTALL.md)。

```sh
tag="v$(cat VERSION)"
git tag -a "$tag" -m "MT7927 / MT6639 Driver Kit $tag"
git push origin "refs/tags/$tag"
```

## 分发内容

源码归档供离线验证和复建。发布附件包含三个编译后的 kext。EFI、调试文件和现场日志留在测试环境。对外分发前，应将构件哈希与[固件来源及条款](../NOTICE.md)一起核对。旧提交中曾含现场网络标识，公开现有 Git 历史与分发已清理源码归档是两项独立操作。
