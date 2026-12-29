// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_json.hpp"
#include "cl/io.hpp"
#include <json.hpp>
#include <charconv>
#include <set>

namespace cl {
namespace {
using Json = nlohmann::json;
Json parse(std::string_view raw) {
    ensure(raw.size() <= max_light_json_bytes, "oversize light client JSON");
    ensure(raw.find('\0') == raw.npos, "unexpected NUL in light client JSON");
    // Catch duplicate keys before the JSON library replaces earlier values.
    // A full range of 128 mainnet committee updates uses under 100k events.
    std::vector<std::set<std::string>> keys;
    usize events = 0;
    auto check = [&](int depth, Json::parse_event_t event, Json &item) {
        using Event = Json::parse_event_t;
        ensure(depth <= 12 && ++events <= 200000, "oversize light client JSON tree");
        if (event == Event::object_start)
            keys.emplace_back();
        else if (event == Event::key)
            ensure(keys.back().insert(item.get_ref<const std::string &>()).second,
                   "duplicate light client JSON field");
        else if (event == Event::object_end)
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
Buffer binary(const Json &value) {
    auto encoded = string_value(value);
    ensure(encoded.starts_with("0x"), "expected 0x-prefixed bytes");
    return unhex(encoded);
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
template <usize N> void read(const Spec &spec, const Json &value, Bytes<N> &out) {
    Codec<Bytes<N>>::read(spec, binary(value), out);
}
template <Shape S> void read(const Spec &spec, const Json &value, Bits<S> &out) {
    Codec<Bits<S>>::read(spec, binary(value), out);
}
template <class T, Shape S> void read(const Spec &spec, const Json &value, Seq<T, S> &out) {
    if constexpr (std::is_same_v<T, u8>) {
        Codec<Seq<T, S>>::read(spec, binary(value), out);
    } else {
        ensure(value.is_array(), "expected a light client vector");
        bounds(S, spec).check(value.size());
        for (auto &item : value) {
            T element{};
            read(spec, item, element);
            out.push_back(std::move(element));
        }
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
    auto response = parse(raw);
    auto fork = version(response);
    LightClientBootstrap result;
    read(network.at(fork), response.at("data"), result);
    return {fork, std::move(result)};
}
std::vector<std::pair<Fork, LightClientUpdate>>
read_light_updates_json(const Spec &network, std::string_view raw, LightJsonResponse expected) {
    auto response = parse(raw);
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
