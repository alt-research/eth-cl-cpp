// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_json.hpp"
#include "cl/io.hpp"
#include <json.hpp>
#include <array>
#include <charconv>
#include <set>

namespace cl {
namespace {
using Json = nlohmann::json;
template <usize N> void read(const Spec &, const Json &, Bytes<N> &);
Json parse(const Spec &network, std::string_view raw) {
    ensure(raw.size() <= max_light_json_bytes, "oversize light client JSON");
    ensure(raw.find('\0') == raw.npos, "unexpected NUL in light client JSON");
    // Catch duplicate keys before the JSON library replaces earlier values.
    // A full range of 128 mainnet committee updates uses under 100k events.
    std::vector<std::set<std::string>> keys;
    bool expect_pubkeys = false;
    std::optional<Buffer> pubkeys;
    usize events = 0;
    auto check = [&](int depth, Json::parse_event_t event, Json &item) {
        using Event = Json::parse_event_t;
        ensure(depth <= 12 && ++events <= 200000, "oversize light client JSON tree");
        // Accumulate a contiguous committee like Grandine's vector visitor.
        // Discard each hex string as soon as it is decoded. Text JSON cannot
        // supply the binary node used internally for the completed array.
        if (expect_pubkeys) {
            ensure(event == Event::array_start, "expected a committee key array");
            expect_pubkeys = false;
            pubkeys.emplace();
            return true;
        }
        if (pubkeys) {
            if (event == Event::array_end) {
                // Reject short lists before retaining their reserved capacity.
                bounds(Shape::SyncCommitteeSize, network).check(pubkeys->size() / sizeof(Pubkey));
                item = Json::binary(std::move(*pubkeys));
                pubkeys.reset();
                return true;
            }
            ensure(event == Event::value, "expected a committee key");
            ensure(pubkeys->size() / sizeof(Pubkey) < network.sync_committee_size,
                   "too many committee keys");
            Pubkey key;
            read(network, item, key);
            if (pubkeys->empty())
                pubkeys->reserve(sizeof(Pubkey) * std::min<u64>(network.sync_committee_size, 512));
            pubkeys->insert(pubkeys->end(), key.begin(), key.end());
            return false;
        }
        if (event == Event::object_start)
            keys.emplace_back();
        else if (event == Event::key) {
            const auto &name = item.get_ref<const std::string &>();
            ensure(keys.back().insert(name).second, "duplicate light client JSON field");
            expect_pubkeys = name == "pubkeys";
        } else if (event == Event::object_end)
            keys.pop_back();
        return true;
    };
    try {
        return Json::parse(raw.begin(), raw.end(), check);
    } catch (const Json::exception &) {
        throw Invalid("malformed light client JSON");
    }
}
std::string_view string_value(const Json &value) {
    ensure(value.is_string(), "expected a string in light client JSON");
    return value.get_ref<const std::string &>();
}
std::string_view hex_string(const Json &value) {
    auto encoded = string_value(value);
    ensure(encoded.starts_with("0x"), "expected 0x-prefixed bytes");
    return encoded;
}
Buffer binary(const Json &value) {
    return unhex(hex_string(value));
}
Root base_fee(std::string_view digits) {
    // JSON uses unsigned decimal, SSZ stores uint256 in little-endian order.
    ensure(!digits.empty() && digits.size() <= 78, "invalid base fee");
    Root bytes{};
    for (char c : digits) {
        ensure(c >= '0' && c <= '9', "invalid base fee digit");
        unsigned carry = c - '0';
        for (auto &byte : bytes) {
            carry += 10u * byte;
            byte = u8(carry);
            carry >>= 8;
        }
        ensure(!carry, "base fee exceeds uint256");
    }
    return bytes;
}
void read(const Spec &, const Json &value, u64 &out) {
    const auto digits = string_value(value);
    const auto end = digits.data() + digits.size();
    auto parsed = std::from_chars(digits.data(), end, out);
    ensure(parsed.ec == std::errc{} && parsed.ptr == end, "invalid light client uint64");
}
// A mainnet committee has 512 fixed-size keys. Decode directly into each
// field instead of growing and copying a temporary buffer for every key.
constexpr auto hex_digits = [] {
    std::array<u8, 256> table{};
    table.fill(0xff);
    for (u8 i = 0; i < 10; ++i)
        table['0' + i] = i;
    for (u8 i = 0; i < 6; ++i)
        table['a' + i] = table['A' + i] = u8(i + 10);
    return table;
}();
template <usize N> void read(const Spec &, const Json &value, Bytes<N> &out) {
    static_assert(std::is_base_of_v<Plain<Bytes<N>>, Codec<Bytes<N>>>);
    const auto digits = hex_string(value).substr(2);
    ensure(digits.size() == 2 * N, "wrong SSZ field size");
    // Accumulate errors before shifting so either nibble can invalidate a byte.
    u8 check = 0;
    for (usize i = 0; i < N; ++i) {
        const auto hi = hex_digits[u8(digits[2 * i])];
        const auto lo = hex_digits[u8(digits[2 * i + 1])];
        check |= hi | lo;
        out[i] = u8((hi << 4) | lo);
    }
    ensure(check < 16, "invalid hex");
}
template <Shape S> void read(const Spec &spec, const Json &value, Bits<S> &out) {
    Codec<Bits<S>>::read(spec, binary(value), out);
}
template <class T, Shape S> void read(const Spec &spec, const Json &value, Seq<T, S> &out) {
    if constexpr (std::is_same_v<T, u8>) {
        Codec<Seq<T, S>>::read(spec, binary(value), out);
    } else if constexpr (std::is_same_v<T, Pubkey> && S == Shape::SyncCommitteeSize) {
        ensure(value.is_binary(), "expected packed committee keys");
        Codec<Seq<T, S>>::read(spec, value.get_binary(), out);
    } else {
        ensure(value.is_array(), "expected a light client vector");
        bounds(S, spec).check(value.size());
        std::vector<T> elements(value.size());
        usize index = 0;
        for (const auto &item : value)
            read(spec, item, elements[index++]);
        out.replace(std::move(elements));
    }
}
// Follow the production container visitor so fork-specific branch lengths
// and execution fields agree with the SSZ decoder.
template <class T> void read(const Spec &spec, const Json &value, T &out) {
    ensure(value.is_object(), "expected a light client object");
    usize fields = 0;
    auto visit = [&](auto &field, std::string_view key) {
        auto it = value.find(key);
        ensure(it != value.end(), "missing light client field");
        ++fields;
        if constexpr (std::is_same_v<T, ExecutionPayloadHeader> &&
                      std::is_same_v<std::remove_cvref_t<decltype(field)>, Root>) {
            if (key == "base_fee_per_gas") {
                field = base_fee(string_value(*it));
                return;
            }
        }
        read(spec, *it, field);
    };
    T::visit(spec, out, visit);
    ensure(value.size() == fields, "unexpected light client field");
}
Fork version(const Json &response) {
    ensure(response.is_object() && response.size() == 2 && response.contains("version") &&
               response.contains("data") && response.at("data").is_object(),
           "expected versioned light client response");
    auto fork = parse_fork(string_value(response.at("version")));
    ensure(fork >= Fork::Altair && fork < Fork::Izar, "unsupported light client version");
    return fork;
}
std::pair<Fork, LightClientUpdate> update(const Spec &network, const Json &response, bool full) {
    auto fork = version(response);
    const auto spec = network.at(fork);
    const auto &body = response.at("data");
    if (full || body.contains("next_sync_committee")) {
        LightClientUpdate result;
        read(spec, body, result);
        return {fork, std::move(result)};
    }
    // The Altair sync protocol promotes partial updates before validation.
    auto result = zero<LightClientUpdate>(spec);
    auto common = [&](auto &partial) {
        read(spec, body, partial);
        result.attested_header = std::move(partial.attested_header);
        result.sync_aggregate = std::move(partial.sync_aggregate);
        result.signature_slot = partial.signature_slot;
    };
    if (body.contains("finalized_header")) {
        LightClientFinalityUpdate partial;
        common(partial);
        result.finalized_header = std::move(partial.finalized_header);
        result.finality_branch = std::move(partial.finality_branch);
    } else {
        LightClientOptimisticUpdate partial;
        common(partial);
    }
    return {fork, std::move(result)};
}
} // namespace
std::pair<Fork, LightClientBootstrap> read_light_bootstrap_json(const Spec &network,
                                                                std::string_view raw) {
    auto response = parse(network, raw);
    auto fork = version(response);
    LightClientBootstrap result;
    read(network.at(fork), response.at("data"), result);
    return {fork, std::move(result)};
}
std::vector<std::pair<Fork, LightClientUpdate>>
read_light_updates_json(const Spec &network, std::string_view raw, LightJsonResponse expected) {
    auto response = parse(network, raw);
    if (expected == LightJsonResponse::Range)
        ensure(response.is_array(), "expected updates-by-range array");
    if (expected == LightJsonResponse::Finality || expected == LightJsonResponse::Optimistic) {
        ensure(response.contains("data"), "expected one light client update");
        const auto &body = response.at("data");
        ensure(!body.contains("next_sync_committee") &&
                   body.contains("finalized_header") == (expected == LightJsonResponse::Finality),
               "wrong light client response type");
    }
    std::vector<std::pair<Fork, LightClientUpdate>> result;
    if (response.is_array()) {
        ensure(!response.empty() && response.size() <= 128, "invalid light client update count");
        result.reserve(response.size());
        for (auto &item : response)
            result.push_back(update(network, item, true));
    } else
        result.push_back(update(network, response, false));
    return result;
}
} // namespace cl
