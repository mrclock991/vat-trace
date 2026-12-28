#pragma once

#include <pl/Mod.hpp>

namespace vat {

class TraceMod {
public:
    static TraceMod& instance();

    bool load();
    bool enable();
    bool disable();
    bool unload();

private:
    TraceMod();
    pl::mod::NativeMod& mSelf;
    bool mHookInstalled{false};
    bool mBuilderHookInstalled{false};
    bool mVirtualResolverHookInstalled{false};
};

} // namespace vat
