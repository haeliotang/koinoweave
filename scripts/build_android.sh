#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Cross-build kw-ffi and kw-cli for Android arm64 and look at the results. This proves that they
# compile and link. Nothing runs on a device or an emulator.
#
# ANDROID_NDK_HOME: NDK 26.3.11579264. ANDROID_API: lowest API level, a build setting only.
# The caller selects a Rust toolchain that has the target aarch64-linux-android.
set -euo pipefail
cd "$(dirname "$0")/.."

NDK_VERSION=26.3.11579264
TARGET=aarch64-linux-android
API="${ANDROID_API:-24}"

if [ "$(sed -n 's/^Pkg.Revision *= *//p' "$ANDROID_NDK_HOME/source.properties")" != "$NDK_VERSION" ]; then
    echo "error: $ANDROID_NDK_HOME is not NDK $NDK_VERSION" >&2
    exit 1
fi
bin=$(echo "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
export CC_aarch64_linux_android="$bin/$TARGET$API-clang"
export CXX_aarch64_linux_android="$bin/$TARGET$API-clang++"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"

cargo build --locked --target "$TARGET" -p kw-ffi -p kw-cli

out="${CARGO_TARGET_DIR:-target}/$TARGET/debug"
for file in "$out/kw" "$out/libkw_ffi.so"; do
    header=$("$bin/llvm-readelf" -h "$file")
    grep -q 'Machine: *AArch64' <<<"$header" || { echo "FAIL: $file is not arm64" >&2; exit 1; }
    # Anything else would have to be shipped with the application.
    other=$("$bin/llvm-readelf" -d "$file" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | grep -Evx 'lib(c|m|dl|log)\.so' || true)
    [ -z "$other" ] || { echo "FAIL: $file needs $other" >&2; exit 1; }
done
exported=$("$bin/llvm-nm" -D --defined-only "$out/libkw_ffi.so" | grep -c ' T kw_ffi_')
[ "$exported" -eq 6 ] || { echo "FAIL: libkw_ffi.so exports $exported functions, not 6" >&2; exit 1; }
echo "ok: kw and libkw_ffi.so built for $TARGET, API $API, NDK $NDK_VERSION; not run"
