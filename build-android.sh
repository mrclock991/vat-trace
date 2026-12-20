#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NDK_VERSION="28.2.13676358"

if ! command -v cmake >/dev/null 2>&1; then
  echo "ERROR: CMake 3.22+ is required." >&2
  exit 1
fi
if ! command -v ninja >/dev/null 2>&1; then
  echo "ERROR: Ninja is required." >&2
  exit 1
fi

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  if [[ -n "${ANDROID_NDK_ROOT:-}" ]]; then
    ANDROID_NDK_HOME="$ANDROID_NDK_ROOT"
  elif [[ -n "${ANDROID_HOME:-}" && -d "${ANDROID_HOME}/ndk/${NDK_VERSION}" ]]; then
    ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/${NDK_VERSION}"
  elif [[ -n "${ANDROID_SDK_ROOT:-}" && -d "${ANDROID_SDK_ROOT}/ndk/${NDK_VERSION}" ]]; then
    ANDROID_NDK_HOME="${ANDROID_SDK_ROOT}/ndk/${NDK_VERSION}"
  fi
fi

if [[ -z "${ANDROID_NDK_HOME:-}" || ! -f "${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake" ]]; then
  cat >&2 <<MSG
ERROR: Android NDK ${NDK_VERSION} was not found.
Set ANDROID_NDK_HOME to the NDK directory containing build/cmake/android.toolchain.cmake.
This project must be built for ARM64; a normal Termux clang build is not sufficient.
MSG
  exit 1
fi

BUILD_DIR="${ROOT_DIR}/build-arm64-v8a"
cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-28 \
  -DANDROID_STL=c++_shared

cmake --build "${BUILD_DIR}" --target levi_package --parallel
printf '\nBuilt package: %s\n' "${BUILD_DIR}/vat_icon_trace-0.1.0-arm64-v8a.levipack"
