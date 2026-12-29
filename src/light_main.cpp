// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/light.hpp"
#include "cl/light_json.hpp"
#include <charconv>
#include <fstream>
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
static std::string response(const fs::path &path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    auto n = file.tellg();
    ensure(n > 0 && n <= std::streamoff(max_light_json_bytes), "invalid light client JSON file size");
    std::string raw(usize(n), '\0');
    file.seekg(0);
    ensure(bool(file.read(raw.data(), n)), "failed to read light client JSON");
    return raw;
}
int main(int argc, char *argv[]) {
    const bool json = argc > 1 && std::string_view(argv[1]) == "--beacon-json";
    if (json) {
        --argc;
        ++argv;
    }
    if (argc < 6 || std::string_view(argv[1]) == "--help") {
        std::cout
            << "light CONFIG GENESIS_VALIDATORS_ROOT TRUSTED_BLOCK_ROOT CURRENT_SLOT "
               "FORK:BOOTSTRAP [FORK:UPDATE ...]\n"
               "light --beacon-json CONFIG GENESIS_VALIDATORS_ROOT TRUSTED_BLOCK_ROOT CURRENT_SLOT "
               "BOOTSTRAP.json [UPDATE.json ...]\n";
        return argc == 2 && std::string_view(argv[1]) == "--help" ? 0 : 2;
    }
    try {
        Spec s = read_network(text(argv[1]));
        auto genesis = root_arg(argv[2]), trusted = root_arg(argv[3]);
        u64 now = 0;
        std::string_view slot = argv[4];
        auto result = std::from_chars(slot.begin(), slot.end(), now);
        ensure(result.ec == std::errc{} && result.ptr == slot.end(), "invalid current slot");
        auto [fork, bootstrap] = [&] {
            if (json)
                return read_light_bootstrap_json(s, response(argv[5]));
            auto [schema, data] = input(argv[5]);
            return std::pair{schema, decode<LightClientBootstrap>(s.at(schema), data)};
        }();
        ensure(now >= bootstrap.header.beacon.slot, "bootstrap is in the future");
        auto fork_at = [&](u64 at) { return s.fork_at(at / s.slots_per_epoch); };
        if (json)
            ensure(fork == fork_at(bootstrap.header.beacon.slot), "wrong bootstrap version");
        LightStore store(s.at(fork), genesis, trusted, bootstrap);
        for (int i = 6; i < argc; ++i) {
            if (json) {
                std::optional<u64> previous;
                for (const auto &[schema, update] : read_light_updates_json(s, response(argv[i]))) {
                    ensure(schema == fork_at(update.attested_header.beacon.slot),
                           "wrong update version");
                    auto period = update.attested_header.beacon.slot / s.slots_per_epoch /
                                  s.epochs_per_sync_committee_period;
                    ensure(!previous || period == *previous + 1, "nonconsecutive light client updates");
                    previous = period;
                    store.apply(schema, update, now);
                }
                continue;
            }
            auto [schema, raw] = input(argv[i]);
            store.apply(schema, decode<LightClientUpdate>(s.at(schema), raw), now);
        }
        auto print = [&](const char *type, const LightHead &h) {
            std::cout << type << " slot " << h.beacon.slot << " block_root "
                      << hex(hash_tree_root(s, h.beacon)) << " state_root " << hex(h.beacon.state_root);
            if (json && fork_at(h.beacon.slot) >= Fork::Capella)
                std::cout << (fork_at(h.beacon.slot) >= Fork::Gloas ? " execution_hash "
                                                                    : " execution_root ")
                          << hex(h.execution);
            std::cout << "\n";
        };
        print("finalized", store.finalized());
        print("optimistic", store.optimistic());
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "light: " << e.what() << "\n";
        return 1;
    }
}
