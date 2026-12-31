#!/bin/sh
# Builds VirtPlatform.kext, the kext of what QEMU's virt machine lacks for macOS (a software AES engine, CPUs started on the boot CPU's PAC keys, the aux disk as util storage), in the form Ambrosia places: an arm64e
# MH_KEXT_BUNDLE with chained fixups, whose imports from the kernel are
# flat-namespace binds. It needs the macOS SDK and nothing else: no Kernel
# Debug Kit, no Xcode project.
#
# Usage: build.sh [OUT_DIR]
# Writes OUT_DIR/VirtPlatform.kext. OUT_DIR defaults to build/ beside this script.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/build}
kext=$out/VirtPlatform.kext
sdk=$(xcrun --show-sdk-path)
obj=$(mktemp -d)
trap 'rm -rf "$obj"' EXIT

# Kernel code: no C++ exceptions, RTTI or standard library, and the kernel's
# own headers in place of the user-space ones.
xcrun clang -target arm64e-apple-macos11 -x c++ -std=c++17 -Wall \
  -mkernel -fapple-kext -nostdinc \
  -fno-builtin -fno-common -fno-exceptions -fno-rtti -fno-stack-protector \
  -I"$sdk/System/Library/Frameworks/Kernel.framework/Headers" -I"$here" -O2 \
  -c "$here/aes_engine.cpp" -o "$obj/aes_engine.o"
xcrun clang -target arm64e-apple-macos11 -x c++ -std=c++17 -Wall \
  -mkernel -fapple-kext -nostdinc \
  -fno-builtin -fno-common -fno-exceptions -fno-rtti -fno-stack-protector \
  -I"$sdk/System/Library/Frameworks/Kernel.framework/Headers" -I"$here" -O2 \
  -c "$here/cpu_on_keys.cpp" -o "$obj/cpu_on_keys.o"

# -kext makes an MH_KEXT_BUNDLE. -undefined dynamic_lookup leaves the
# kernel's symbols as flat-namespace imports, which Ambrosia binds at boot
# against the kernel collection on the guest's disk. -fixup_chains writes
# the pointers as chained fixups, the form Ambrosia reads.
rm -rf "$kext"
mkdir -p "$kext/Contents/MacOS"
xcrun clang -target arm64e-apple-macos11 -nostdlib -fapple-kext \
  -Xlinker -kext -Xlinker -undefined -Xlinker dynamic_lookup \
  -Xlinker -fixup_chains \
  "$obj/aes_engine.o" "$obj/cpu_on_keys.o" -o "$kext/Contents/MacOS/VirtPlatform"
cp "$here/Info.plist" "$kext/Contents/Info.plist"
echo "built $kext"
