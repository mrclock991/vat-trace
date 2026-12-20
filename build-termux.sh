#!/usr/bin/env bash
set -Eeuo pipefail

# Experimental on-device build path for Termux on an ARM64 Android phone.
# It uses Termux Clang as an Android-target compiler plus the Android system
# libraries exported by the ndk-multilib package. It is not the official NDK
# CMake toolchain path and therefore performs strict preflight checks first.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="${ROOT_DIR}/termux-build.log"
BUILD_DIR="${ROOT_DIR}/build-termux-arm64"
MOD_FILE="${BUILD_DIR}/vat_icon_trace-0.1.0-arm64-v8a.levipack"

exec > >(tee "${LOG_FILE}") 2>&1

echo "[VAT] Visual Armor Trims diagnostic — Termux build"
echo "[VAT] This builds only the diagnostic hook, not the finished port."
echo "[VAT] Build log: ${LOG_FILE}"

fail() {
  echo "[VAT][ERROR] $*" >&2
  exit 1
}

PREFIX_DIR="${PREFIX:-}"
if [[ -z "${PREFIX_DIR}" ]]; then
  CLANG_PATH="$(command -v clang++ || true)"
  [[ -n "${CLANG_PATH}" ]] || fail "clang++ was not found. Run this inside Termux."
  PREFIX_DIR="$(cd "$(dirname "${CLANG_PATH}")/.." && pwd)"
fi

[[ -x "${PREFIX_DIR}/bin/clang++" ]] || fail "Termux clang++ not found under ${PREFIX_DIR}/bin."
[[ "$(uname -m)" == "aarch64" ]] || fail "This project requires an ARM64 Android device; uname -m returned '$(uname -m)'."

for tool in cmake ninja git; do
  command -v "${tool}" >/dev/null 2>&1 || fail "Missing '${tool}'. Install it with pkg install ${tool}."
done

CXX="${PREFIX_DIR}/bin/clang++"
TARGET="aarch64-linux-android28"
COMPILER_TARGET="$(${CXX} -dumpmachine 2>/dev/null || true)"
case "${COMPILER_TARGET}" in
  aarch64*android*|aarch64*linux*) ;;
  *) fail "clang++ does not report an ARM64 Android-compatible target (reported '${COMPILER_TARGET}')." ;;
esac

NDK_LIB_DIR="${PREFIX_DIR}/opt/ndk-multilib/aarch64-linux-android/lib"
ALT_NDK_LIB_DIR="${PREFIX_DIR}/aarch64-linux-android/lib"
[[ -d "${NDK_LIB_DIR}" || -d "${ALT_NDK_LIB_DIR}" ]] || fail \
  "Termux ndk-multilib libraries were not found. Expected ${NDK_LIB_DIR}. Install ndk-multilib."

# The Termux ndk-multilib package places the NDK's Android system libraries in
# opt/ndk-multilib/<target-triple>/lib and may create convenience symlinks.
LIB_SEARCH_DIRS=()
[[ -d "${NDK_LIB_DIR}" ]] && LIB_SEARCH_DIRS+=("${NDK_LIB_DIR}")
[[ -d "${ALT_NDK_LIB_DIR}" ]] && LIB_SEARCH_DIRS+=("${ALT_NDK_LIB_DIR}")
LIB_SEARCH_DIRS+=("${PREFIX_DIR}/lib")

for lib in libandroid.so liblog.so libEGL.so libGLESv3.so; do
  found=false
  for dir in "${LIB_SEARCH_DIRS[@]}"; do
    if [[ -e "${dir}/${lib}" ]]; then found=true; break; fi
  done
  [[ "${found}" == true ]] || fail "Missing ${lib} in Termux ndk-multilib library directories."
done

# ndk-sysroot intentionally omits EGL/GLES headers from its copied include
# tree; some Termux setups provide compatible headers via their graphics dev
# packages. Refuse to compile if those headers are absent.
for header in android/log.h jni.h EGL/egl.h GLES3/gl3.h; do
  [[ -f "${PREFIX_DIR}/include/${header}" ]] || fail \
    "Missing ${header} under ${PREFIX_DIR}/include. Install libglvnd-dev plus the required Android headers; no files have been changed."
done

CMAKE_VERSION="$(cmake --version | head -n1)"
NINJA_VERSION="$(ninja --version)"
echo "[VAT] Prefix: ${PREFIX_DIR}"
echo "[VAT] Clang target reported: ${COMPILER_TARGET}"
echo "[VAT] CMake: ${CMAKE_VERSION}"
echo "[VAT] Ninja: ${NINJA_VERSION}"
echo "[VAT] Explicit compiler target: ${TARGET}"
echo "[VAT] Android libraries: ${LIB_SEARCH_DIRS[*]}"

# Check that Termux Clang actually compiles Android-target code and that the
# EGL/GLES headers parse together. This catches common ndk-sysroot/Mesa header
# mismatches before FetchContent or the full Preloader build starts.
if ! printf '%s\n' \
  '#ifndef __ANDROID__' \
  '#error compiler target is not Android' \
  '#endif' \
  '#include <android/log.h>' \
  '#include <jni.h>' \
  '#include <EGL/egl.h>' \
  '#include <GLES3/gl3.h>' \
  'int main() { return 0; }' \
  | "${CXX}" --target="${TARGET}" -std=c++20 -I"${PREFIX_DIR}/include" -x c++ -fsyntax-only -; then
  fail "Android/EGL/GLES header preflight failed. Inspect the compiler output above; no package was created."
fi

# CMake is told that this is an Android build because the Preloader SDK's
# CMakeLists checks ANDROID and CMAKE_ANDROID_ARCH_ABI. The actual compiler
# target is explicitly Android arm64/API 28; no host x86 objects are used.
LIB_PATH_CMAKE="$(IFS=';'; echo "${LIB_SEARCH_DIRS[*]}")"
cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -G Ninja \
  -DANDROID=TRUE \
  -DCMAKE_ANDROID_ARCH_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-28 \
  -DCMAKE_CXX_COMPILER="${CXX}" \
  -DCMAKE_CXX_COMPILER_TARGET="${TARGET}" \
  -DCMAKE_CXX_FLAGS="-I${PREFIX_DIR}/include" \
  -DCMAKE_LIBRARY_PATH="${LIB_PATH_CMAKE}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON

BUILD_JOBS="${BUILD_JOBS:-2}"
[[ "${BUILD_JOBS}" =~ ^[1-4]$ ]] || fail "Set BUILD_JOBS to a number from 1 to 4 to protect phone memory."
cmake --build "${BUILD_DIR}" --target levi_package --parallel "${BUILD_JOBS}"

[[ -s "${MOD_FILE}" ]] || fail "Build finished without the expected package: ${MOD_FILE}"
command -v unzip >/dev/null 2>&1 || fail "unzip is required to verify the generated .levipack."
unzip -t "${MOD_FILE}"
unzip -l "${MOD_FILE}"

echo
echo "[VAT][SUCCESS] Diagnostic package created:"
echo "${MOD_FILE}"
echo "[VAT] This is still a trace-only diagnostic. It does not change armor icons."
