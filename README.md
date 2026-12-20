# Visual Armor Trims — LeviLauncher icon trace (diagnostic stage)

This is a **diagnostic-only ARM64 LeviLauncher native mod** for the exact `libminecraftpe.so` supplied for this project. It is not the finished Visual Armor Trims port and does not change item icons, textures, armor, trims, or gameplay.

The mod attempts to hook Bedrock's statically identified `ItemIconManager::getIcon(const ResolvedItemIconInfo &, bool)` entry. It forwards the original arguments to the original function and returns the original result unchanged. It records a bounded sample of the icon-info input so the next stage can identify which data distinguishes armor item icons and trim variants.

## Exact binary lock

The uploaded library is:

- ELF64, little-endian, AArch64
- Bedrock build string: `1.26.71.01_RC0`
- GNU Build ID: `fe42af0577971740c92ff18cd32978ef4287d824`
- SHA-256: `09179300af57e4948b505d7402b7ea0a07cc54b1af6b2911c039db7619f76b78`
- Verified `getIcon` function entry RVA: `0x0aee41fc`
- 48-byte entry signature: unique in the supplied binary

The runtime mod checks the GNU Build ID, resolves the 48-byte signature through the Preloader signature resolver, and verifies the resolved RVA. **It refuses to install the hook if any check fails.** This prevents accidentally applying the trace to another Bedrock build.

A standalone binary verifier is included:

```bash
python3 tools/verify_bedrock_binary.py /path/to/libminecraftpe.so
```

## What the trace records

For each selected unique call sample it logs:

- caller RVA within `libminecraftpe.so`
- the boolean argument
- the first string field, decoded using the libc++ short/long string representation observed in the target function
- raw 36-byte `ResolvedItemIconInfo` prefix
- raw words at offsets `+0x18`, `+0x1c`, and `+0x20`

The labels `word18`, `kind1c`, and `word20` are intentionally descriptive placeholders; their semantic meanings are not assumed. The raw bytes are retained so they can be interpreted after observing real calls.

The trace logs up to 512 ordinary unique samples and continues to log unique samples whose first string looks armor/trim-related. Repeated samples are suppressed. The detour calls the original method unchanged.

## Build requirements

- Android SDK
- Android NDK `28.2.13676358`
- CMake `3.22+`
- Ninja
- ARM64 ABI `arm64-v8a`
- LeviLauncher Android Preloader SDK `0.2.2` (fetched by CMake)

The project follows the public LeviLauncher Android native-mod SDK. A normal host/Termux `clang++` build is not sufficient: the `.so` must be built with the Android NDK toolchain.

### Build on a machine with the Android NDK

Set `ANDROID_NDK_HOME` to the NDK directory and run:

```bash
./build-android.sh
```

Expected output:

```text
build-arm64-v8a/vat_icon_trace-0.1.0-arm64-v8a.levipack
```

### Build directly on an ARM64 Android phone (Termux — experimental)

The project also includes `build-termux.sh`. This route uses Termux Clang with an explicit Android ARM64/API 28 target and the Android system libraries installed by Termux `ndk-multilib`. It is an experimental alternative to the official NDK CMake toolchain; it has **not** been run on the user's phone.

The script checks for `clang++`, CMake, Ninja, Git, the `ndk-multilib` Android libraries, and the Android/EGL/GLES headers before configuring anything. In Termux, install the build tools and NDK support packages if they are not already present:

```bash
pkg update
pkg install clang cmake ninja git ndk-sysroot ndk-multilib libglvnd-dev
```

The script also requires these headers under `$PREFIX/include`: `android/log.h`, `jni.h`, `EGL/egl.h`, and `GLES3/gl3.h`. Termux's `ndk-sysroot` package omits EGL/GLES headers; install `libglvnd-dev` for the GL headers. The script compiles a small Android/EGL/GLES preflight before starting the full build, and stops if those headers do not work together.

Run from the extracted project folder:

```bash
chmod +x build-termux.sh
./build-termux.sh
```

The full output is saved to `termux-build.log`, including errors. If the build succeeds, the package is written to `build-termux-arm64/vat_icon_trace-0.1.0-arm64-v8a.levipack`. Do not import it unless the script reaches `[VAT][SUCCESS]`.

### Build with GitHub Actions

The included `.github/workflows/build.yml` builds the ARM64 `.levipack` when manually dispatched or when pushed to the `main` branch. Upload this project directory to a GitHub repository, open **Actions**, run **Build LeviLauncher diagnostic**, then download the `vat-icon-trace-arm64` artifact from the completed workflow run.

## Device test

1. Confirm the game uses the exact library build above. The diagnostic will refuse to hook a different build.
2. Import `vat_icon_trace-0.1.0-arm64-v8a.levipack` into LeviLauncher and enable it.
3. Start Bedrock and open the inventory/creative inventory so item icons are requested.
4. Inspect the LeviLauncher/Android log output for the `Visual Armor Trims Icon Trace` tag.
5. Export the log and provide it with the game version/build ID if continuing the port.

This trace does not yet create a visual difference. Its purpose is to establish the real icon-info data flow before any icon selection is modified.

## Safety and compatibility

- Exact Build ID check: required.
- Exact function signature check: required.
- Exact function RVA check: required.
- If any check fails, no hook is installed.
- The hook forwards to the original method unchanged.
- The hook is removed on mod disable/unload.
- This source package is **not itself an importable `.levipack`**. The compiled Android binary is produced by the NDK build.
