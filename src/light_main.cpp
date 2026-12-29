// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/light.hpp"
#include <charconv>
#include <iostream>

using namespace cl;
static Root root_arg(std::string_view text) {
    auto bytes = unhex(text);
    ensure(bytes.size() == 32, "expected a 32-byte root");
    return chunk(bytes);
}
static std::pair<Fork, Buffer> input(std::string_view arg) {
    auto split = arg.find(':');
    ensure(split != arg.npos, "supply FORK:FILE for each SSZ object");
    auto fork = parse_fork(arg.substr(0, split));
    return {fork, read_file(arg.substr(split + 1))};
}
int main(int argc, char *argv[]) {
    if (argc < 6 || std::string_view(argv[1]) == "--help") {
        std::cout << "light CONFIG GENESIS_VALIDATORS_ROOT TRUSTED_BLOCK_ROOT CURRENT_SLOT "
                     "FORK:BOOTSTRAP [FORK:UPDATE ...]\n";
        return argc == 2 && std::string_view(argv[1]) == "--help" ? 0 : 2;
    }
    try {
        Spec s(minimal_preset(argv[1]));
        configure(s, argv[1]);
        auto genesis = root_arg(argv[2]), trusted = root_arg(argv[3]);
        u64 now = 0;
        std::string_view slot = argv[4];
        auto result = std::from_chars(slot.begin(), slot.end(), now);
        ensure(result.ec == std::errc{} && result.ptr == slot.end(), "invalid current slot");
        auto [fork, data] = input(argv[5]);
        auto start = s.at(fork);
        auto bootstrap = decode<LightClientBootstrap>(start, data);
        ensure(now >= bootstrap.header.beacon.slot, "bootstrap is in the future");
        LightStore store(start, genesis, trusted, bootstrap);
        for (int i = 6; i < argc; ++i) {
            auto [schema, raw] = input(argv[i]);
            store.apply(schema, decode<LightClientUpdate>(s.at(schema), raw), now);
        }
        auto print = [&](const char *type, const LightHead &h) {
            std::cout << type << " slot " << h.beacon.slot << " block_root "
                      << hex(hash_tree_root(s, h.beacon)) << " state_root " << hex(h.beacon.state_root)
                      << "\n";
        };
        print("finalized", store.finalized());
        print("optimistic", store.optimistic());
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "light: " << e.what() << "\n";
        return 1;
    }
}
