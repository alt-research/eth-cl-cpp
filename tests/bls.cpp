// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/transition.hpp"
namespace cl {
namespace {
template <usize N> Bytes<N> fixed(std::string_view input) {
    auto pos = input.find("0x");
    ensure(pos != input.npos && input.size() - pos >= 2 * N + 2, "missing BLS value");
    auto raw = unhex(input.substr(pos, 2 * N + 2));
    Bytes<N> out;
    std::copy_n(raw.begin(), N, out.begin());
    return out;
}
} // namespace
void check_bls(const fs::path &dir, const std::string &handler) {
    auto data = text(dir / "data.yaml");
    const auto split = data.find("output:");
    ensure(split != data.npos, "missing BLS output");
    auto input = std::string_view(data).substr(0, split);
    auto output = std::string_view(data).substr(split + 7);
    std::vector<Pubkey> keys;
    for (auto pos = input.find("- '0x"); pos != input.npos; pos = input.find("- '0x", pos + 1))
        keys.push_back(fixed<48>(input.substr(pos)));
    Shared cache;
    if (handler == "eth_aggregate_pubkeys") {
        std::optional<Pubkey> actual;
        try {
            actual = cache.aggregate_key(keys);
        } catch (const Invalid &) {
        }
        if (output.find("null") != output.npos)
            ensure(!actual, "accepted invalid public keys");
        else
            ensure(actual == fixed<48>(output), "aggregate public key mismatch");
    } else {
        ensure(handler == "eth_fast_aggregate_verify", "unknown BLS handler");
        auto message = fixed<32>(input.substr(input.find("message:")));
        auto signature = fixed<96>(input.substr(input.find("signature:")));
        bool valid = false;
        try {
            valid = keys.empty() ? signature == INFINITY_SIGNATURE
                                 : cache.signature_set(keys, message, signature).valid();
        } catch (const Invalid &) {
        }
        ensure(output.find(valid ? "true" : "false") != output.npos, "aggregate verification mismatch");
    }
}
} // namespace cl
