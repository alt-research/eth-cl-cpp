// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/types.hpp"
#include <iostream>
namespace cl {
template <class T> static void check(const Spec &s, const fs::path &dir) {
    auto b = read_file(dir / "serialized.ssz_snappy");
    if (fs::exists(dir / "meta.yaml") &&
        text(dir / "meta.yaml").find("valid: false") != std::string::npos) {
        try {
            (void)decode<T>(s, b);
        } catch (const Invalid &) {
            return;
        }
        throw Invalid("accepted invalid SSZ encoding");
    }
    auto x = decode<T>(s, b);
    ensure(encode(s, x) == b, "SSZ round trip mismatch");
    auto expected = text(dir / "roots.yaml");
    auto pos = expected.find("0x");
    ensure(pos != std::string::npos && expected.substr(pos, 66) == hex(hash_tree_root(s, x)),
           "hash_tree_root mismatch");
}
void check_static(const Spec &s, const fs::path &dir, const std::string &name) {
#include "types.inc"
    throw Invalid("unrecognized SSZ type");
}
} // namespace cl
