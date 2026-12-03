#!/bin/bash
set -eu
cd "$(dirname "$0")"
abi=${1:?path to target 25G241 ABI headers}
sdk=$(xcrun --sdk macosx --show-sdk-path)
res=$(clang -print-resource-dir)
flags=(-arch x86_64 -mmacosx-version-min=10.15 -mkernel -nostdinc -fno-builtin -fno-common -fno-stack-protector
       -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT -isystem "$res/include"
       -I"$sdk/System/Library/Frameworks/Kernel.framework/Headers" -I"$abi" -Isrc -I../src -O2 -g0 -Wall
       -Wno-unused-parameter -Wno-deprecated-declarations)
cpp=(-fapple-kext -std=gnu++17 -nostdinc++ -fno-exceptions -fno-rtti -fno-use-cxa-atexit
     -fno-register-global-dtors-with-atexit -Wno-inconsistent-missing-override)
target=out/MtkWlanNative.kext/Contents
mkdir -p out/obj "$target/MacOS"
objects=()
for unit in MtkNativeTrace MtkWlanNativeProvider MtkWlanNative MtkWlanNativeIf MtkWlanNativeReq MtkAwdl; do
    clang++ "${flags[@]}" "${cpp[@]}" -c "src/$unit.cpp" -o "out/obj/$unit.o"
    objects+=("out/obj/$unit.o")
done
clang "${flags[@]}" -std=gnu11 -DKEXT_ID=org.watchthelight.MtkWlanNative '-DKEXT_VERSION="0.4.16d45"' -c src/kmod_info.c -o out/obj/kmod_info.o
clang++ -arch x86_64 -mmacosx-version-min=10.15 -nostdlib -Xlinker -kext -Xlinker -export_dynamic "${objects[@]}" out/obj/kmod_info.o -L"$sdk/usr/lib" -lkmodc++ -lkmod "$res/lib/darwin/libclang_rt.cc_kext.a" -o "$target/MacOS/MtkWlanNative"
cp Info.plist "$target/"
dwarfdump --uuid "$target/MacOS/MtkWlanNative"
