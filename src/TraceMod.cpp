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
#include <limits>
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
constexpr uintptr_t kExpectedIconInfoBuilderRva = 0x0aee415c;
constexpr std::string_view kIconInfoBuilderSignature =
    "FF 83 01 D1 FD 7B 04 A9 F4 4F 05 A9 FD 03 01 91 "
    "54 D0 3B D5 F3 03 02 2A 88 16 40 F9 A8 83 1F F8 "
    "E8 03 00 91 F9 AB 44 95 E0 03 00 91 E1 03 13 2A";
// Item-icon virtual resolver: verified unique 40-byte signature in the exact target binary.
constexpr uintptr_t kExpectedVirtualResolverRva = 0x1006aa2c;
// Controlled v0.5.0 visual test: redirect one trimmed chestplate to the
// vanilla Bedrock item-atlas key that selects chestplate material variants.
constexpr std::string_view kOverrideSourceName = "netherite:trimmed_diamond_chestplate";
constexpr std::string_view kOverrideReplacementName = "vat_diamond_chestplate_coast_netherite";
constexpr std::string_view kVirtualResolverSignature =
    "FF 83 04 D1 FD 7B 0C A9 FC 6B 00 F9 FA 67 0E A9 "
    "F8 5F 0F A9 F6 57 10 A9 F4 4F 11 A9 FD 03 03 91 "
    "5A D0 3B D5 F3 03 08 AA";
constexpr size_t kMaxResolverContextSamples = 256;
constexpr size_t kMaxOrdinaryUniqueSamples = 512;

using GetIconFn = const void* (*)(const void* resolvedInfo, bool flag);
using IconInfoBuilderFn = const void* (*)(const void* source, uint32_t index, uint32_t flags);
// AArch64 returns this 0x38-byte non-trivial object indirectly through x8.
// The target method constructs its first field as libc++ std::string.
struct ResolvedItemIconInfo {
    std::string name;
    std::array<uint8_t, 0x20> tail{};
};
static_assert(sizeof(ResolvedItemIconInfo) == 0x38);
using VirtualResolverFn = ResolvedItemIconInfo (*)(
    const void* self, const void* source, uint32_t index, uint32_t flags);
GetIconFn gOriginalGetIcon = nullptr;
IconInfoBuilderFn gOriginalIconInfoBuilder = nullptr;
VirtualResolverFn gOriginalVirtualResolver = nullptr;
uintptr_t gMinecraftBase = 0;
pl::log::Logger* gLogger = nullptr;
std::atomic<uint64_t> gTotalCalls{0};
std::atomic<uint64_t> gUniqueSamples{0};
std::atomic<uint64_t> gResolverCalls{0};
std::atomic<uint64_t> gResolverContextSamples{0};
std::atomic<uint64_t> gVirtualResolverCalls{0};
std::atomic<uint64_t> gVirtualResolverSamples{0};
std::atomic<uint64_t> gOverrideCalls{0};
std::atomic<uint64_t> gV08ItemStackProbeCalls{0};
constexpr uint64_t kMaxVirtualResolverSamples = 256;
std::mutex gSamplesMutex;
std::unordered_set<uint64_t> gSampleHashes;

struct ResolverContext {
    bool active{false};
    uintptr_t sourceAddress{0};
    uintptr_t adapterAddress{0};
    uintptr_t itemObjectAddress{0};
    uintptr_t vtableAddress{0};
    uintptr_t virtualMethodAddress{0};
    uintptr_t virtualMethodRva{0};
    uint32_t index{0};
    uint32_t flags{0};
    std::array<uint8_t, 0x40> sourceBytes{};
    std::array<uint8_t, 0x30> adapterBytes{};
    std::array<uint8_t, 0x40> itemObjectBytes{};
    size_t sourceBytesRead{0};
    size_t adapterBytesRead{0};
    size_t itemObjectBytesRead{0};
};
thread_local ResolverContext gCurrentResolverContext{};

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

size_t safeReadMemory(uintptr_t address, uint8_t* destination, size_t length) {
    if (address == 0 || destination == nullptr || length == 0) return 0;
    iovec local{destination, length};
    iovec remote{reinterpret_cast<void*>(address), length};
    const ssize_t copied = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    return copied > 0 ? static_cast<size_t>(copied) : 0;
}

template <typename T>
bool safeReadValue(uintptr_t address, T& value) {
    value = T{};
    return safeReadMemory(address, reinterpret_cast<uint8_t*>(&value), sizeof(T)) == sizeof(T);
}

ResolverContext captureResolverContext(const void* source, uint32_t index, uint32_t flags) {
    ResolverContext context{};
    context.active = source != nullptr;
    context.sourceAddress = reinterpret_cast<uintptr_t>(source);
    context.index = index;
    context.flags = flags;
    if (!context.active) return context;

    context.sourceBytesRead = safeReadMemory(
        context.sourceAddress, context.sourceBytes.data(), context.sourceBytes.size());

    uintptr_t adapterAddress = 0;
    if (context.sourceAddress <= std::numeric_limits<uintptr_t>::max() - 8U &&
        safeReadValue(context.sourceAddress + 8U, adapterAddress)) {
        context.adapterAddress = adapterAddress;
    }
    if (context.adapterAddress == 0) return context;

    context.adapterBytesRead = safeReadMemory(
        context.adapterAddress, context.adapterBytes.data(), context.adapterBytes.size());

    uintptr_t itemObjectAddress = 0;
    if (safeReadValue(context.adapterAddress, itemObjectAddress)) {
        context.itemObjectAddress = itemObjectAddress;
    }
    if (context.itemObjectAddress == 0) return context;

    context.itemObjectBytesRead = safeReadMemory(
        context.itemObjectAddress, context.itemObjectBytes.data(), context.itemObjectBytes.size());

    if (!safeReadValue(context.itemObjectAddress, context.vtableAddress) ||
        context.vtableAddress == 0 ||
        context.vtableAddress > std::numeric_limits<uintptr_t>::max() - 0x3a8U) {
        return context;
    }

    safeReadValue(context.vtableAddress + 0x3a8U, context.virtualMethodAddress);
    if (context.virtualMethodAddress >= gMinecraftBase) {
        context.virtualMethodRva = context.virtualMethodAddress - gMinecraftBase;
    }
    return context;
}

class ResolverContextScope {
public:
    explicit ResolverContextScope(const ResolverContext& next)
        : mPrevious(gCurrentResolverContext) {
        gCurrentResolverContext = next;
    }
    ~ResolverContextScope() {
        gCurrentResolverContext = mPrevious;
    }
private:
    ResolverContext mPrevious;
};

uint64_t sampleHash(std::string_view name, const uint8_t* bytes, size_t length,
                    bool flag, uintptr_t callerRva, const ResolverContext& context) {
    uint64_t hash = 1469598103934665603ULL;
    auto add = [&hash](uint8_t byte) {
        hash ^= byte;
        hash *= 1099511628211ULL;
    };
    auto addU64 = [&add](uint64_t value) {
        for (size_t i = 0; i < sizeof(value); ++i) {
            add(static_cast<uint8_t>((value >> (i * 8U)) & 0xffU));
        }
    };
    for (unsigned char c : name) add(c);
    add(0xffU);

    // The first 0x18 bytes are a libc++ std::string object. Hashing that object
    // directly includes its heap pointer for long strings and falsely makes each
    // allocation look like a new icon sample. Hash the decoded text instead.
    for (size_t i = 0x18; i < length; ++i) add(bytes[i]);
    add(flag ? 1U : 0U);
    addU64(callerRva);
    add(context.active ? 1U : 0U);
    if (context.active) {
        addU64(context.index);
        addU64(context.flags);
        addU64(context.virtualMethodRva);

        auto addNormalizedSnapshot = [&add](const uint8_t* snapshot, size_t snapshotLength) {
            size_t offset = 0;
            for (; offset + sizeof(uint64_t) <= snapshotLength; offset += sizeof(uint64_t)) {
                const uint64_t word = loadUnaligned<uint64_t>(snapshot + offset);
                const bool pointerLike =
                    word >= 0x100000000ULL && word <= 0x0000ffffffffffffULL;
                if (pointerLike) {
                    add(0xfeU);
                } else {
                    for (size_t j = 0; j < sizeof(word); ++j) {
                        add(static_cast<uint8_t>((word >> (j * 8U)) & 0xffU));
                    }
                }
            }
            for (; offset < snapshotLength; ++offset) add(snapshot[offset]);
        };
        addNormalizedSnapshot(context.sourceBytes.data(), context.sourceBytesRead);
        addNormalizedSnapshot(context.adapterBytes.data(), context.adapterBytesRead);
        addNormalizedSnapshot(context.itemObjectBytes.data(), context.itemObjectBytesRead);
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

void logResolverContext(const ResolverContext& context, uint64_t iconSample) {
    if (!gLogger || !context.active) return;
    const uint64_t contextSample = gResolverContextSamples.fetch_add(1, std::memory_order_relaxed) + 1;
    if (contextSample > kMaxResolverContextSamples) return;

    gLogger->info(
        "resolver context #{} for getIcon_sample={} source=0x{:x} index={} flags=0x{:08x} "
        "adapter=0x{:x} item_object=0x{:x} vtable=0x{:x} virtual_method=0x{:x} "
        "virtual_method_rva=0x{:x} source_read={} source_raw={} adapter_read={} adapter_raw={} "
        "object_read={} object_raw={}",
        contextSample, iconSample, context.sourceAddress, context.index, context.flags,
        context.adapterAddress, context.itemObjectAddress, context.vtableAddress,
        context.virtualMethodAddress, context.virtualMethodRva,
        context.sourceBytesRead, hexBytes(context.sourceBytes.data(), context.sourceBytesRead),
        context.adapterBytesRead, hexBytes(context.adapterBytes.data(), context.adapterBytesRead),
        context.itemObjectBytesRead, hexBytes(context.itemObjectBytes.data(), context.itemObjectBytesRead));
 }

// v0.8.0: targeted, read-only snapshots of the virtual resolver's two inputs.
// The exact target disassembly uses self+0x58 and reads source+0x08/source+0x10
// through a helper. These are candidate item-data roots, not assumed C++ types.
struct V08ProbeRoot {
    const char* label;
    uintptr_t address;
};

struct V08ProbeChild {
    const char* parentLabel;
    uintptr_t parentAddress;
    size_t fieldOffset;
    uintptr_t address;
};

void probeV08ItemStackData(const void* selfPointer, const void* sourcePointer,
                           uint32_t index, uint32_t flags,
                           std::string_view resultName) {
    if (!gLogger || selfPointer == nullptr || sourcePointer == nullptr) return;
    const uint64_t probe = gV08ItemStackProbeCalls.fetch_add(1, std::memory_order_relaxed) + 1;
    constexpr uint64_t kMaxV08ProbeCalls = 3;
    if (probe > kMaxV08ProbeCalls) return;

    constexpr uintptr_t kMinReadableCandidate = 0x100000000ULL;
    constexpr uintptr_t kMaxReadableCandidate = 0x0000ffffffffffffULL;
    constexpr std::array<std::string_view, 40> kTokens = {
        "Trim", "trim", "Material", "material", "Pattern", "pattern",
        "Damage", "damage", "minecraft:trim", "armor_trim_pattern", "armor_trim_material",
        "sentry", "vex", "wild", "coast", "dune", "wayfinder", "raiser", "shaper",
        "host", "ward", "silence", "tide", "snout", "rib", "eye", "spire", "bolt", "flow",
        "amethyst", "quartz", "copper", "lapis", "diamond", "emerald", "gold", "iron",
        "redstone", "netherite", "resin"
    };

    const uintptr_t self = reinterpret_cast<uintptr_t>(selfPointer);
    const uintptr_t source = reinterpret_cast<uintptr_t>(sourcePointer);
    auto addOffset = [](uintptr_t base, uintptr_t offset) -> uintptr_t {
        return base != 0 && base <= std::numeric_limits<uintptr_t>::max() - offset
            ? base + offset : 0;
    };
    auto readPointerAt = [&](uintptr_t base, uintptr_t offset) -> uintptr_t {
        uintptr_t value = 0;
        const uintptr_t address = addOffset(base, offset);
        if (address != 0) safeReadValue(address, value);
        return value;
    };

    const uintptr_t sourceAt8 = readPointerAt(source, 0x08);
    const uintptr_t sourceAt10 = readPointerAt(source, 0x10);
    const uintptr_t sourceFirst = readPointerAt(source, 0x00);
    const uintptr_t adapterFirst = readPointerAt(sourceAt8, 0x00);

    std::array<V08ProbeRoot, 10> roots = {{
        {"resolver_self", self},
        {"resolver_self_plus_58", addOffset(self, 0x58)},
        {"item_source", source},
        {"source_slot_08", addOffset(source, 0x08)},
        {"source_slot_10", addOffset(source, 0x10)},
        {"source_pointer_08", sourceAt8},
        {"source_pointer_10", sourceAt10},
        {"source_first_field", sourceFirst},
        {"source_adapter", sourceAt8},
        {"adapter_first_item", adapterFirst}
    }};

    gLogger->info(
        "V08 ITEMSTACK PROBE BEGIN probe={} index={} flags=0x{:08x} result_name='{}' "
        "self=0x{:x} source=0x{:x} source_p08=0x{:x} source_p10=0x{:x} "
        "source_first=0x{:x} adapter_first=0x{:x}",
        probe, index, flags, resultName, self, source, sourceAt8, sourceAt10,
        sourceFirst, adapterFirst);

    std::array<uintptr_t, 10> seenRoots{};
    size_t seenRootCount = 0;
    std::array<V08ProbeChild, 20> children{};
    size_t childCount = 0;

    auto scanTokens = [&](const char* nodeLabel, uintptr_t nodeAddress,
                          const uint8_t* bytes, size_t bytesRead) {
        for (std::string_view token : kTokens) {
            bool found = false;
            for (size_t offset = 0; offset + token.size() <= bytesRead; ++offset) {
                if (std::memcmp(bytes + offset, token.data(), token.size()) == 0) {
                    gLogger->info(
                        "V08 ITEMSTACK TOKEN probe={} node={} address=0x{:x} offset=0x{:x} token='{}' encoding=ascii",
                        probe, nodeLabel, nodeAddress, offset, token);
                    found = true;
                    break;
                }
            }
            if (!found) {
                for (size_t offset = 0; offset + token.size() * 2 <= bytesRead; ++offset) {
                    bool wideMatch = true;
                    for (size_t j = 0; j < token.size(); ++j) {
                        if (bytes[offset + j * 2] != static_cast<uint8_t>(token[j]) ||
                            bytes[offset + j * 2 + 1] != 0) {
                            wideMatch = false;
                            break;
                        }
                    }
                    if (wideMatch) {
                        gLogger->info(
                            "V08 ITEMSTACK TOKEN probe={} node={} address=0x{:x} offset=0x{:x} token='{}' encoding=utf16le",
                            probe, nodeLabel, nodeAddress, offset, token);
                        break;
                    }
                }
            }
        }
    };

    // Read and report each explicitly identified root. No pointer is directly
    // dereferenced: all reads go through process_vm_readv-backed safeReadMemory.
    for (const V08ProbeRoot& root : roots) {
        if (root.address < kMinReadableCandidate || root.address > kMaxReadableCandidate) continue;
        bool duplicate = false;
        for (size_t i = 0; i < seenRootCount; ++i) {
            if (seenRoots[i] == root.address) { duplicate = true; break; }
        }
        if (duplicate || seenRootCount >= seenRoots.size()) continue;
        seenRoots[seenRootCount++] = root.address;

        std::array<uint8_t, 0x100> bytes{};
        const size_t bytesRead = safeReadMemory(root.address, bytes.data(), bytes.size());
        if (bytesRead == 0) {
            gLogger->info("V08 ITEMSTACK ROOT probe={} label={} address=0x{:x} read=0",
                          probe, root.label, root.address);
            continue;
        }
        const size_t displayBytes = bytesRead < 0x90 ? bytesRead : 0x90;
        gLogger->info(
            "V08 ITEMSTACK ROOT probe={} label={} address=0x{:x} read={} raw={}",
            probe, root.label, root.address, bytesRead,
            hexBytes(bytes.data(), displayBytes));
        scanTokens(root.label, root.address, bytes.data(), bytesRead);

        // Capture only direct pointer fields from these known roots; do not
        // recursively walk arbitrary heaps or increase the old graph depth.
        for (size_t offset = 0; offset + sizeof(uintptr_t) <= bytesRead; offset += sizeof(uintptr_t)) {
            const uintptr_t candidate = loadUnaligned<uintptr_t>(bytes.data() + offset);
            if (candidate < kMinReadableCandidate || candidate > kMaxReadableCandidate) continue;
            bool known = false;
            for (size_t i = 0; i < seenRootCount; ++i) {
                if (seenRoots[i] == candidate) { known = true; break; }
            }
            for (size_t i = 0; i < childCount && !known; ++i) {
                if (children[i].address == candidate) known = true;
            }
            if (known || childCount >= children.size()) continue;
            children[childCount++] = V08ProbeChild{root.label, root.address, offset, candidate};
        }
    }

    for (size_t i = 0; i < childCount; ++i) {
        const V08ProbeChild& child = children[i];
        std::array<uint8_t, 0x80> bytes{};
        const size_t bytesRead = safeReadMemory(child.address, bytes.data(), bytes.size());
        gLogger->info(
            "V08 ITEMSTACK POINTER probe={} parent={} parent_address=0x{:x} field=0x{:x} target=0x{:x} read={} raw={}",
            probe, child.parentLabel, child.parentAddress, child.fieldOffset, child.address,
            bytesRead, bytesRead == 0 ? std::string{} : hexBytes(bytes.data(), bytesRead < 0x60 ? bytesRead : 0x60));
        if (bytesRead != 0) scanTokens("pointer_child", child.address, bytes.data(), bytesRead);
    }

    gLogger->info(
        "V08 ITEMSTACK PROBE COMPLETE probe={} index={} flags=0x{:08x} roots={} pointer_children={} (read-only; no game data changed)",
        probe, index, flags, seenRootCount, childCount);
}

void logIconInfo(const void* info, bool flag, uintptr_t caller) {
    if (!gLogger || !info) return;

    std::array<uint8_t, kInfoBytesToCapture> raw{};
    std::memcpy(raw.data(), info, raw.size());
    const std::string name = decodeFirstString(raw.data());
    const uintptr_t callerRva =
        caller >= gMinecraftBase ? caller - gMinecraftBase : 0;
    const ResolverContext context = gCurrentResolverContext;
    const uint64_t hash = sampleHash(name, raw.data(), raw.size(), flag, callerRva, context);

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
    if (interesting && context.active) {
        logResolverContext(context, uniqueCount);
    }
}

__attribute__((noinline))
const void* getIconDetour(const void* resolvedInfo, bool flag) {
    gTotalCalls.fetch_add(1, std::memory_order_relaxed);
    const uintptr_t caller = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    logIconInfo(resolvedInfo, flag, caller);

    const GetIconFn original = gOriginalGetIcon;
    if (!original) return nullptr;

    // First visible proof-of-path test. Copy the complete 0x38-byte structure,
    // change only its std::string name, and preserve every remaining field.
    if (resolvedInfo != nullptr) {
        const auto* incoming = static_cast<const ResolvedItemIconInfo*>(resolvedInfo);
        if (incoming->name == kOverrideSourceName) {
            ResolvedItemIconInfo redirected = *incoming;
            redirected.name.assign(kOverrideReplacementName.data(),
                                   kOverrideReplacementName.size());

            const void* result = original(&redirected, flag);
            const uint64_t hit = gOverrideCalls.fetch_add(1, std::memory_order_relaxed) + 1;
            if (gLogger && hit <= 32) {
                gLogger->info(
                    "TEST ICON OVERRIDE #{} source='{}' replacement='{}' flag={} returned=0x{:x}",
                    hit, kOverrideSourceName, kOverrideReplacementName, flag,
                    reinterpret_cast<uintptr_t>(result));
            }
            return result;
        }
    }

    // All non-target icon lookups are forwarded with their original data.
    return original(resolvedInfo, flag);
}

__attribute__((noinline))
const void* iconInfoBuilderDetour(const void* source, uint32_t index, uint32_t flags) {
    gResolverCalls.fetch_add(1, std::memory_order_relaxed);
    const ResolverContext context = captureResolverContext(source, index, flags);
    ResolverContextScope contextScope(context);

    // This wrapper builds ResolvedItemIconInfo and then calls getIcon. The nested
    // getIcon detour can correlate its resolved name with these inputs.
    const IconInfoBuilderFn original = gOriginalIconInfoBuilder;
    return original ? original(source, index, flags) : nullptr;
}

__attribute__((noinline))
ResolvedItemIconInfo virtualResolverDetour(
    const void* self, const void* source, uint32_t index, uint32_t flags) {
    gVirtualResolverCalls.fetch_add(1, std::memory_order_relaxed);
    const VirtualResolverFn original = gOriginalVirtualResolver;
    if (!original) return {};

    // Forward all four arguments unchanged, then inspect the returned icon-info.
    ResolvedItemIconInfo result = original(self, source, index, flags);
    if (gLogger && looksArmorOrTrimRelated(result.name)) {
        const uint64_t sample = gVirtualResolverSamples.fetch_add(1, std::memory_order_relaxed) + 1;
        if (sample <= kMaxVirtualResolverSamples) {
            std::array<uint8_t, 0x38> raw{};
            std::memcpy(raw.data(), &result, raw.size());
            gLogger->info(
                "virtual resolver #{} calls={} self=0x{:x} source=0x{:x} index={} flags=0x{:08x} "
                "result_name='{}' result_raw={}",
                sample, gVirtualResolverCalls.load(std::memory_order_relaxed),
                reinterpret_cast<uintptr_t>(self), reinterpret_cast<uintptr_t>(source),
                index, flags, result.name, hexBytes(raw.data(), raw.size()));
        }
    }
    if (result.name.find("chestplate") != std::string::npos ||
        result.name.find("trimmed") != std::string::npos) {
        probeV08ItemStackData(self, source, index, flags, result.name);
    }
    return result;
}

} // namespace

TraceMod::TraceMod() : mSelf(*pl::mod::NativeMod::current()) {}

TraceMod& TraceMod::instance() {
    static TraceMod mod;
    return mod;
}

bool TraceMod::load() {
    mSelf.getLogger().info("Loaded v0.8.0 targeted ItemStack/trim-data diagnostic.");
    mSelf.getLogger().info("Preserved working icon mapping: '{}' -> '{}' (exact name only).",
                           kOverrideSourceName, kOverrideReplacementName);
    mSelf.getLogger().info("Probe captures virtual resolver self/source roots and selected direct pointers; read-only.");
    mSelf.getLogger().info("Expected Bedrock Build ID: {}", kExpectedBuildId);
    return true;
}

bool TraceMod::enable() {
    LoadedGameInfo game{};
    dl_iterate_phdr(findMinecraftLibrary, &game);
    if (!game.found) {
        mSelf.getLogger().error("Could not find loaded libminecraftpe.so; hooks not installed.");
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

    const uintptr_t iconTarget = pl::memory::resolveSignature(
        kGetIconSignature, "libminecraftpe.so");
    if (iconTarget == 0 || iconTarget < game.base ||
        iconTarget - game.base != kExpectedGetIconRva) {
        mSelf.getLogger().error(
            "getIcon signature did not resolve at expected RVA 0x{:x}; refusing to hook.",
            kExpectedGetIconRva);
        return true;
    }

    const uintptr_t builderTarget = pl::memory::resolveSignature(
        kIconInfoBuilderSignature, "libminecraftpe.so");
    if (builderTarget == 0 || builderTarget < game.base ||
        builderTarget - game.base != kExpectedIconInfoBuilderRva) {
        mSelf.getLogger().error(
            "Icon-info builder signature did not resolve at expected RVA 0x{:x}; refusing to hook.",
            kExpectedIconInfoBuilderRva);
        return true;
    }

    const uintptr_t virtualResolverTarget = pl::memory::resolveSignature(
        kVirtualResolverSignature, "libminecraftpe.so");
    if (virtualResolverTarget == 0 || virtualResolverTarget < game.base ||
        virtualResolverTarget - game.base != kExpectedVirtualResolverRva) {
        mSelf.getLogger().error(
            "Virtual icon resolver signature did not resolve at expected RVA 0x{:x}; refusing to hook.",
            kExpectedVirtualResolverRva);
        return true;
    }

    gMinecraftBase = game.base;
    gLogger = &mSelf.getLogger();

    void* originalIcon = nullptr;
    const int iconHookResult = pl::memory::hook(
        reinterpret_cast<void*>(iconTarget),
        reinterpret_cast<void*>(&getIconDetour),
        &originalIcon,
        pl::memory::HookPriority::Normal);
    if (iconHookResult != 0 || originalIcon == nullptr) {
        if (iconHookResult == 0) {
            pl::memory::unhook(reinterpret_cast<void*>(iconTarget),
                               reinterpret_cast<void*>(&getIconDetour));
        }
        gLogger->error("ItemIconManager::getIcon hook failed (result={}, original={}).",
                       iconHookResult, originalIcon != nullptr);
        gLogger = nullptr;
        gMinecraftBase = 0;
        return true;
    }
    gOriginalGetIcon = reinterpret_cast<GetIconFn>(originalIcon);
    mHookInstalled = true;

    void* originalBuilder = nullptr;
    const int builderHookResult = pl::memory::hook(
        reinterpret_cast<void*>(builderTarget),
        reinterpret_cast<void*>(&iconInfoBuilderDetour),
        &originalBuilder,
        pl::memory::HookPriority::Normal);
    if (builderHookResult != 0 || originalBuilder == nullptr) {
        if (builderHookResult == 0) {
            pl::memory::unhook(reinterpret_cast<void*>(builderTarget),
                               reinterpret_cast<void*>(&iconInfoBuilderDetour));
        }
        const bool iconRollback = pl::memory::unhook(
            reinterpret_cast<void*>(iconTarget),
            reinterpret_cast<void*>(&getIconDetour));
        if (iconRollback) {
            mHookInstalled = false;
            gOriginalGetIcon = nullptr;
            gLogger = nullptr;
            gMinecraftBase = 0;
        }
        mSelf.getLogger().error(
            "Icon-info builder hook failed (result={}, original={}); getIcon rollback={}.",
            builderHookResult, originalBuilder != nullptr, iconRollback);
        return true;
    }

    gOriginalIconInfoBuilder = reinterpret_cast<IconInfoBuilderFn>(originalBuilder);
    mBuilderHookInstalled = true;

    void* originalVirtualResolver = nullptr;
    const int virtualResolverHookResult = pl::memory::hook(
        reinterpret_cast<void*>(virtualResolverTarget),
        reinterpret_cast<void*>(&virtualResolverDetour),
        &originalVirtualResolver,
        pl::memory::HookPriority::Normal);
    if (virtualResolverHookResult != 0 || originalVirtualResolver == nullptr) {
        if (virtualResolverHookResult == 0) {
            pl::memory::unhook(reinterpret_cast<void*>(virtualResolverTarget),
                               reinterpret_cast<void*>(&virtualResolverDetour));
        }
        const bool builderRollback = pl::memory::unhook(
            reinterpret_cast<void*>(builderTarget), reinterpret_cast<void*>(&iconInfoBuilderDetour));
        const bool iconRollback = pl::memory::unhook(
            reinterpret_cast<void*>(iconTarget), reinterpret_cast<void*>(&getIconDetour));
        mBuilderHookInstalled = !builderRollback;
        mHookInstalled = !iconRollback;
        if (builderRollback) gOriginalIconInfoBuilder = nullptr;
        if (iconRollback) gOriginalGetIcon = nullptr;
        mSelf.getLogger().error(
            "Virtual icon resolver hook failed (result={}, original={}); builder rollback={}, getIcon rollback={}",
            virtualResolverHookResult, originalVirtualResolver != nullptr, builderRollback, iconRollback);
        if (builderRollback && iconRollback) {
            gLogger = nullptr;
            gMinecraftBase = 0;
        }
        return true;
    }

    gOriginalVirtualResolver = reinterpret_cast<VirtualResolverFn>(originalVirtualResolver);
    mVirtualResolverHookInstalled = true;
    gLogger->info(
        "Three diagnostic hooks installed: virtual resolver RVA 0x{:x}, icon-info builder RVA 0x{:x}, getIcon RVA 0x{:x}. "
        "All forward their original arguments and results unchanged.",
        kExpectedVirtualResolverRva, kExpectedIconInfoBuilderRva, kExpectedGetIconRva);
    return true;
}

bool TraceMod::disable() {
    if (mVirtualResolverHookInstalled) {
        const uintptr_t target = gMinecraftBase + kExpectedVirtualResolverRva;
        const bool removed = pl::memory::unhook(
            reinterpret_cast<void*>(target),
            reinterpret_cast<void*>(&virtualResolverDetour));
        mSelf.getLogger().info("Virtual icon resolver hook removed={} calls={} samples={}",
                               removed, gVirtualResolverCalls.load(), gVirtualResolverSamples.load());
        if (!removed) {
            mSelf.getLogger().error("Could not remove virtual resolver hook; forwarding state remains active for safety.");
            return false;
        }
        mVirtualResolverHookInstalled = false;
    }

    if (mBuilderHookInstalled) {
        const uintptr_t target = gMinecraftBase + kExpectedIconInfoBuilderRva;
        const bool removed = pl::memory::unhook(
            reinterpret_cast<void*>(target),
            reinterpret_cast<void*>(&iconInfoBuilderDetour));
        mSelf.getLogger().info("Icon-info builder hook removed={}", removed);
        if (!removed) {
            mSelf.getLogger().error(
                "Could not remove icon-info builder hook; forwarding state remains active for safety.");
            return false;
        }
        mBuilderHookInstalled = false;
    }

    if (mHookInstalled) {
        const uintptr_t target = gMinecraftBase + kExpectedGetIconRva;
        const bool removed = pl::memory::unhook(
            reinterpret_cast<void*>(target),
            reinterpret_cast<void*>(&getIconDetour));
        mSelf.getLogger().info(
            "getIcon hook removed={} calls={} resolver_calls={} unique_samples={} resolver_contexts={}",
            removed, gTotalCalls.load(), gResolverCalls.load(),
            gUniqueSamples.load(), gResolverContextSamples.load());
        if (!removed) {
            mSelf.getLogger().error(
                "Could not remove getIcon hook; forwarding state remains active for safety.");
            return false;
        }
        mHookInstalled = false;
    }

    gOriginalVirtualResolver = nullptr;
    gOriginalIconInfoBuilder = nullptr;
    gOriginalGetIcon = nullptr;
    gLogger = nullptr;
    gMinecraftBase = 0;
    return true;
}

bool TraceMod::unload() {
    if ((mHookInstalled || mBuilderHookInstalled || mVirtualResolverHookInstalled) && !disable()) {
        return false;
    }
    return true;
}

} // namespace vat
