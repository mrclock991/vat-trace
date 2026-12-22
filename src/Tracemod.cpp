#include "TraceMod.hpp"

#include <pl/Logger.hpp>
#include <pl/memory/Hook.hpp>
#include <pl/memory/Signature.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <iomanip>
#include <link.h>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/uio.h>
#include <unistd.h>
#include <unordered_set>

namespace vat {
namespace {

// This trace is deliberately locked to one exact libminecraftpe.so build.
constexpr std::string_view kExpectedBuildId =
    "fe42af0577971740c92ff18cd32978ef4287d824";
constexpr uintptr_t kExpectedGetIconRva = 0x0aee41fc;
constexpr std::string_view kGetIconSignature =
    "FF C3 04 D1 FD 7B 0D A9 FC 73 00 F9 FA 67 0F A9 "
    "F8 5F 10 A9 F6 57 11 A9 F4 4F 12 A9 FD 43 03 91 "
    "57 D0 3B D5 F3 03 00 AA F4 03 01 2A";
// The verified target function reads this structure through offset +0x34.
// Capture the complete 0x38-byte range, not only the first 0x24 bytes.
constexpr size_t kInfoBytesToCapture = 0x38;
constexpr size_t kMaxOrdinaryUniqueSamples = 512;

using GetIconFn = const void* (*)(const void* resolvedInfo, bool flag);
GetIconFn gOriginalGetIcon = nullptr;
uintptr_t gMinecraftBase = 0;
pl::log::Logger* gLogger = nullptr;
std::atomic<uint64_t> gTotalCalls{0};
std::atomic<uint64_t> gUniqueSamples{0};
std::mutex gSamplesMutex;
std::unordered_set<uint64_t> gSampleHashes;

struct LoadedGameInfo {
    uintptr_t base{0};
    std::string path;
    std::string buildId;
    bool found{false};
};

size_t align4(size_t value) {
    return (value + 3U) & ~size_t(3U);
}

std::string readBuildId(const dl_phdr_info* info) {
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr)& phdr = info->dlpi_phdr[i];
        if (phdr.p_type != PT_NOTE || phdr.p_memsz < sizeof(ElfW(Nhdr))) {
            continue;
        }

        const auto* cursor = reinterpret_cast<const uint8_t*>(
            static_cast<uintptr_t>(info->dlpi_addr) + phdr.p_vaddr);
        size_t remaining = static_cast<size_t>(phdr.p_memsz);
        while (remaining >= sizeof(ElfW(Nhdr))) {
            ElfW(Nhdr) note{};
            std::memcpy(&note, cursor, sizeof(note));
            const size_t nameSize = align4(static_cast<size_t>(note.n_namesz));
            const size_t descSize = align4(static_cast<size_t>(note.n_descsz));
            const size_t total = sizeof(ElfW(Nhdr)) + nameSize + descSize;
            if (total > remaining) {
                break;
            }

            const uint8_t* name = cursor + sizeof(ElfW(Nhdr));
            const uint8_t* desc = name + nameSize;
            if (note.n_type == NT_GNU_BUILD_ID && note.n_namesz >= 3 &&
                std::memcmp(name, "GNU", 3) == 0) {
                std::ostringstream out;
                out << std::hex << std::setfill('0');
                for (size_t j = 0; j < note.n_descsz; ++j) {
                    out << std::setw(2) << static_cast<unsigned>(desc[j]);
                }
                return out.str();
            }

            cursor += total;
            remaining -= total;
        }
    }
    return {};
}

int findMinecraftLibrary(dl_phdr_info* info, size_t, void* opaque) {
    auto* result = static_cast<LoadedGameInfo*>(opaque);
    const char* path = info->dlpi_name ? info->dlpi_name : "";
    const std::string_view pathView(path);
    const size_t slash = pathView.find_last_of('/');
    const std::string_view baseName =
        slash == std::string_view::npos ? pathView : pathView.substr(slash + 1);
    if (baseName != "libminecraftpe.so") {
        return 0;
    }

    result->base = static_cast<uintptr_t>(info->dlpi_addr);
    result->path.assign(pathView);
    result->buildId = readBuildId(info);
    result->found = true;
    return 1;
}

std::string hexBytes(const uint8_t* data, size_t length) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (size_t i = 0; i < length; ++i) {
        if (i != 0) out << ' ';
        out << std::setw(2) << static_cast<unsigned>(data[i]);
    }
    return out.str();
}

template <typename T>
T loadUnaligned(const uint8_t* data) {
    T value{};
    std::memcpy(&value, data, sizeof(T));
    return value;
}

// The callee's ARM64 instructions interpret the first field as libc++ std::string:
// short form uses byte[0] >> 1 and inline data at +1; long form uses size at +8
// and data pointer at +16. Keep this display bounded and diagnostic-only.
std::string decodeFirstString(const uint8_t* raw) {
    const uint8_t tag = raw[0];
    const bool isLong = (tag & 1U) != 0;
    const uint64_t length = isLong
        ? loadUnaligned<uint64_t>(raw + 8)
        : static_cast<uint64_t>(tag >> 1U);
    if (length == 0) return {};
    if (length > 512) return "<string-length-out-of-range>";

    if (!isLong) {
        // libc++ short strings are stored inside the ResolvedItemIconInfo object.
        if (length > 22) return "<invalid-short-string-size>";
        return std::string(reinterpret_cast<const char*>(raw + 1),
                           static_cast<size_t>(length));
    }

    // Long-string storage is external to the object. Read it with process_vm_readv
    // so an unexpected pointer yields a failed read rather than a direct bad access.
    const uintptr_t address = loadUnaligned<uintptr_t>(raw + 16);
    if (address == 0) return "<null-long-string-pointer>";
    std::array<char, 512> copy{};
    iovec local{copy.data(), static_cast<size_t>(length)};
    iovec remote{reinterpret_cast<void*>(address), static_cast<size_t>(length)};
    const ssize_t copied = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    if (copied != static_cast<ssize_t>(length)) {
        return "<unreadable-long-string>";
    }
    return std::string(copy.data(), static_cast<size_t>(length));
}

uint64_t sampleHash(const uint8_t* bytes, size_t length, bool flag,
                    uintptr_t callerRva) {
    uint64_t hash = 1469598103934665603ULL;
    auto add = [&hash](uint8_t byte) {
        hash ^= byte;
        hash *= 1099511628211ULL;
    };
    for (size_t i = 0; i < length; ++i) add(bytes[i]);
    add(flag ? 1U : 0U);
    for (size_t i = 0; i < sizeof(callerRva); ++i) {
        add(static_cast<uint8_t>((callerRva >> (i * 8U)) & 0xffU));
    }
    return hash;
}

bool looksArmorOrTrimRelated(std::string_view text) {
    std::string lower(text);
    for (char& c : lower) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return lower.find("trim") != std::string::npos ||
           lower.find("helmet") != std::string::npos ||
           lower.find("chestplate") != std::string::npos ||
           lower.find("leggings") != std::string::npos ||
           lower.find("boots") != std::string::npos ||
           lower.find("armor") != std::string::npos ||
           lower.find("armour") != std::string::npos;
}

void logIconInfo(const void* info, bool flag, uintptr_t caller) {
    if (!gLogger || !info) return;

    std::array<uint8_t, kInfoBytesToCapture> raw{};
    std::memcpy(raw.data(), info, raw.size());
    const std::string name = decodeFirstString(raw.data());
    const uintptr_t callerRva =
        caller >= gMinecraftBase ? caller - gMinecraftBase : 0;
    const uint64_t hash = sampleHash(raw.data(), raw.size(), flag, callerRva);

    bool isNew = false;
    uint64_t uniqueCount = 0;
    {
        std::lock_guard<std::mutex> lock(gSamplesMutex);
        isNew = gSampleHashes.insert(hash).second;
        uniqueCount = isNew ? ++gUniqueSamples : gUniqueSamples.load();
    }

    const bool interesting = looksArmorOrTrimRelated(name);
    if (!isNew || (uniqueCount > kMaxOrdinaryUniqueSamples && !interesting)) {
        return;
    }

    const uint32_t word18 = loadUnaligned<uint32_t>(raw.data() + 0x18);
    const uint32_t kind1c = loadUnaligned<uint32_t>(raw.data() + 0x1c);
    const uint32_t word20 = loadUnaligned<uint32_t>(raw.data() + 0x20);
    const uint32_t word24 = loadUnaligned<uint32_t>(raw.data() + 0x24);
    const uint32_t word28 = loadUnaligned<uint32_t>(raw.data() + 0x28);
    const uint32_t word2c = loadUnaligned<uint32_t>(raw.data() + 0x2c);
    const uint32_t word30 = loadUnaligned<uint32_t>(raw.data() + 0x30);
    const uint32_t word34 = loadUnaligned<uint32_t>(raw.data() + 0x34);
    const uint64_t callCount = gTotalCalls.load(std::memory_order_relaxed);
    gLogger->info(
        "getIcon sample #{} calls={} caller_rva=0x{:x} flag={} name='{}' "
        "word18=0x{:08x} kind1c={} field20=0x{:08x} "
        "tail24=[{:08x},{:08x},{:08x},{:08x},{:08x}] raw={}",
        uniqueCount, callCount, callerRva, flag, name, word18, kind1c, word20,
        word24, word28, word2c, word30, word34,
        hexBytes(raw.data(), raw.size()));
}

__attribute__((noinline))
const void* getIconDetour(const void* resolvedInfo, bool flag) {
    gTotalCalls.fetch_add(1, std::memory_order_relaxed);
    const uintptr_t caller = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    logIconInfo(resolvedInfo, flag, caller);

    // No behavior is changed: every invocation is forwarded to Bedrock unchanged.
    const GetIconFn original = gOriginalGetIcon;
    return original ? original(resolvedInfo, flag) : nullptr;
}

} // namespace

TraceMod::TraceMod() : mSelf(*pl::mod::NativeMod::current()) {}

TraceMod& TraceMod::instance() {
    static TraceMod mod;
    return mod;
}

bool TraceMod::load() {
    mSelf.getLogger().info("Loaded diagnostic-only mod; no icons or gameplay will be modified.");
    mSelf.getLogger().info("Expected Bedrock Build ID: {}", kExpectedBuildId);
    return true;
}

bool TraceMod::enable() {
    LoadedGameInfo game{};
    dl_iterate_phdr(findMinecraftLibrary, &game);
    if (!game.found) {
        mSelf.getLogger().error("Could not find loaded libminecraftpe.so; hook not installed.");
        return true;
    }

    mSelf.getLogger().info("Found libminecraftpe.so at base=0x{:x}, path='{}'",
                           game.base, game.path);
    if (game.buildId != kExpectedBuildId) {
        mSelf.getLogger().error(
            "Build ID mismatch. Expected {}, got '{}'. Refusing to hook.",
            kExpectedBuildId, game.buildId);
        return true;
    }

    const uintptr_t target = pl::memory::resolveSignature(
        kGetIconSignature, "libminecraftpe.so");
    if (target == 0) {
        mSelf.getLogger().error("getIcon entry signature did not resolve; refusing to hook.");
        return true;
    }
    if (target < game.base || target - game.base != kExpectedGetIconRva) {
        mSelf.getLogger().error(
            "Signature resolved at unexpected RVA 0x{:x}; expected 0x{:x}. Refusing to hook.",
            target >= game.base ? target - game.base : 0, kExpectedGetIconRva);
        return true;
    }

    gMinecraftBase = game.base;
    gLogger = &mSelf.getLogger();
    void* original = nullptr;
    const int hookResult = pl::memory::hook(
        reinterpret_cast<void*>(target),
        reinterpret_cast<void*>(&getIconDetour),
        &original,
        pl::memory::HookPriority::Normal);
    if (hookResult != 0 || original == nullptr) {
        if (hookResult == 0) {
            pl::memory::unhook(reinterpret_cast<void*>(target),
                               reinterpret_cast<void*>(&getIconDetour));
        }
        gLogger->error("Preloader hook installation failed (result={}, original={}).",
                       hookResult, original != nullptr);
        gLogger = nullptr;
        return true;
    }

    gOriginalGetIcon = reinterpret_cast<GetIconFn>(original);
    mHookInstalled = true;
    gLogger->info(
        "Diagnostic hook installed at RVA 0x{:x}. Calls are forwarded unchanged. "
        "Open inventory and inspect armor icons to collect samples.",
        kExpectedGetIconRva);
    return true;
}

bool TraceMod::disable() {
    if (mHookInstalled) {
        const uintptr_t target = gMinecraftBase + kExpectedGetIconRva;
        const bool removed = pl::memory::unhook(
            reinterpret_cast<void*>(target),
            reinterpret_cast<void*>(&getIconDetour));
        mSelf.getLogger().info(
            "Diagnostic hook removed={} calls={} unique_samples={}",
            removed, gTotalCalls.load(), gUniqueSamples.load());
        if (!removed) {
            mSelf.getLogger().error(
                "Could not remove diagnostic hook; leaving forwarding state intact for safety.");
            return false;
        }
        mHookInstalled = false;
    }
    gOriginalGetIcon = nullptr;
    gLogger = nullptr;
    gMinecraftBase = 0;
    return true;
}

bool TraceMod::unload() {
    if (mHookInstalled && !disable()) {
        return false;
    }
    return true;
}

} // namespace vat