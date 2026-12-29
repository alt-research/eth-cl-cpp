// SPDX-License-Identifier: GPL-3.0-only
#include "light_sync.hpp"
#include "local_stream.hpp"
#include "cl/io.hpp"
#include "cl/light_binary.hpp"
#include "cl/light_json.hpp"
#include "cl/node.hpp"
#include "cl/publish.hpp"
#include "http.hpp"
#include <charconv>

namespace cl {
namespace {
using std::string;
using std::string_view;

struct Query {
    enum Kind { Bootstrap, Range, Finality, Optimistic } kind;
    u64 start = 0, count = 0;
};
u64 decimal(string_view text) {
    u64 value = 0;
    auto end = text.data() + text.size();
    auto parsed = std::from_chars(text.data(), end, value);
    ensure(parsed.ptr == end && parsed.ec == std::errc{}, "invalid light client range");
    return value;
}
Query parse_action(string_view action) {
    if (action == "bootstrap")
        return {Query::Bootstrap};
    if (action == "finality")
        return {Query::Finality};
    if (action == "optimistic")
        return {Query::Optimistic};
    constexpr string_view prefix = "updates:";
    ensure(action.starts_with(prefix), "invalid light client action");
    action.remove_prefix(prefix.size());
    auto colon = action.find(':');
    ensure(colon != action.npos, "expected updates:START_PERIOD:COUNT");
    auto start = decimal(action.substr(0, colon));
    auto count = decimal(action.substr(colon + 1));
    ensure(count && count <= 128 && count - 1 <= UINT64_MAX - start, "invalid light client range");
    return {Query::Range, start, count};
}

string_view trim(string_view text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
        text.remove_suffix(1);
    return text;
}
void check_type(const Http::Headers &headers, bool binary) {
    ensure(headers.content_type.has_value(), "missing response content type");
    string type = *headers.content_type;
    for (auto &c : type)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    auto remaining = string_view(type);
    auto next = [&]() {
        auto end = remaining.find(';');
        auto result = trim(remaining.substr(0, end));
        remaining = end == remaining.npos ? string_view{} : remaining.substr(end + 1);
        return result;
    };
    ensure(next() == (binary ? "application/octet-stream" : "application/json"),
           "wrong light client content type");
    while (!remaining.empty()) {
        const auto parameter = next();
        const auto equals = parameter.find('=');
        if (trim(parameter.substr(0, equals)) == "charset") {
            ensure(equals != parameter.npos, "invalid charset parameter");
            auto charset = trim(parameter.substr(equals + 1));
            ensure(!binary && (charset == "utf-8" || charset == "\"utf-8\""),
                   "expected UTF-8 light client JSON");
        }
    }
}
struct Reply {
    Buffer bytes;
    std::optional<Fork> version;
    string_view text() const { return {reinterpret_cast<const char *>(bytes.data()), bytes.size()}; }
    Fork required_version() const {
        ensure(version.has_value(), "missing Eth-Consensus-Version");
        return *version;
    }
    void check(Fork fork) const {
        ensure(!version || *version == fork, "conflicting light client versions");
    }
};
class HttpSource {
    const Spec &network;
    const Root &genesis;
    string base;
    bool binary;
    Http http;
    Reply get(const string &path) {
        Http::Headers headers;
        auto bytes = http.request(base + "/eth/v1/beacon/light_client/" + path, binary, {}, {}, false,
                                  45000, &headers, max_light_json_bytes);
        check_type(headers, binary);
        Reply reply{std::move(bytes), {}};
        if (headers.consensus_version)
            reply.version = parse_fork(*headers.consensus_version);
        return reply;
    }

  public:
    HttpSource(const Spec &s, const Root &root, string url, bool ssz)
        : network(s), genesis(root), base(std::move(url)), binary(ssz) {
        ensure((base.starts_with("https://") || base.starts_with("http://")) &&
                   base.find_first_of("?#@") == string::npos,
               "expected Beacon API base URL");
        const auto authority = base.find("://") + 3;
        ensure(base.size() > authority && base[authority] != '/', "missing Beacon API host");
        while (base.back() == '/')
            base.pop_back();
    }
    std::pair<Fork, LightClientBootstrap> bootstrap(const Root &trusted) {
        auto response = get("bootstrap/" + hex(trusted));
        if (binary) {
            auto fork = response.required_version();
            return {fork, read_light_bootstrap_ssz(network, fork, response.bytes)};
        }
        auto result = read_light_bootstrap_json(network, response.text());
        response.check(result.first);
        return result;
    }
    std::vector<std::pair<Fork, LightClientUpdate>> updates(Query query) {
        auto route = query.kind == Query::Range ? "updates?start_period=" + std::to_string(query.start) +
                                                      "&count=" + std::to_string(query.count)
                     : query.kind == Query::Finality ? "finality_update"
                                                     : "optimistic_update";
        auto response = get(route);
        std::vector<std::pair<Fork, LightClientUpdate>> results;
        if (!binary) {
            auto type = query.kind == Query::Range      ? LightJsonResponse::Range
                        : query.kind == Query::Finality ? LightJsonResponse::Finality
                                                        : LightJsonResponse::Optimistic;
            results = read_light_updates_json(network, response.text(), type);
        } else if (query.kind == Query::Range)
            results = read_light_range_ssz(network, genesis, response.bytes);
        else {
            auto fork = response.required_version();
            auto read =
                query.kind == Query::Finality ? read_light_finality_ssz : read_light_optimistic_ssz;
            results.emplace_back(fork, read(network, fork, response.bytes));
        }
        for (const auto &entry : results)
            response.check(entry.first);
        return results;
    }
    void checkpoint(const BeaconBlockHeader &header, const fs::path &output) {
        // A moving finalized alias might refer to a newer checkpoint or a
        // missed slot. Ask for the precise post-block state committed here.
        Http::Headers headers;
        auto raw = http.request(base + "/eth/v2/debug/beacon/states/" + hex(header.state_root), true, {},
                                {}, false, 180000, &headers, 512u << 20);
        check_type(headers, true);
        auto s = network;
        const auto fork = s.fork_at(header.slot / s.slots_per_epoch);
        ensure(headers.consensus_version && *headers.consensus_version == names[usize(fork)],
               "wrong checkpoint response version");
        ensure(read_slot(raw, 40) == header.slot, "wrong checkpoint slot");
        const auto state = load_state(s, raw);
        ensure(state.genesis_validators_root == genesis, "wrong checkpoint genesis");
        ensure(hash_tree_root(s, state) == header.state_root, "checkpoint state root mismatch");
        ensure(latest_root(s, state, header.state_root) == hash_tree_root(s, header),
               "checkpoint does not match finalized header");
        publish(output, raw);
    }
};

class StreamSource {
    const Spec &network;
    const Root &genesis;
    const fs::path &path;
    u64 timeout_ms;

    template <class Take> void exchange(rpc::Request request, Take take) {
        auto data = request.write(network);
        rpc::Response response(network, genesis, request);
        stream_exchange(path, timeout_ms, network, request.method, data, [&](View packet) {
            auto chunk = response.read(packet);
            ensure(packet.empty(), "trailing light client response data");
            if (auto *error = std::get_if<rpc::Error>(&chunk))
                throw Invalid("light peer returned error " + std::to_string(error->code));
            take(chunk);
        });
        response.finish();
    }
    Fork schema(const LightClientHeader &header) const {
        return network.fork_at(header.beacon.slot / network.slots_per_epoch);
    }

  public:
    StreamSource(const Spec &s, const Root &root, const fs::path &socket, u64 timeout)
        : network(s), genesis(root), path(socket), timeout_ms(timeout) {
        ensure(valid_socket_path(path), "invalid stream socket path");
        ensure(timeout_ms && timeout_ms <= 300000, "invalid stream timeout");
        ensure(s.max_payload_size && s.max_payload_size <= (64u << 20), "invalid payload size");
    }
    std::pair<Fork, LightClientBootstrap> bootstrap(const Root &trusted) {
        LightClientBootstrap seed;
        exchange({rpc::Protocol::LightBootstrap, trusted},
                 [&](rpc::Chunk &chunk) { seed = std::move(std::get<LightClientBootstrap>(chunk)); });
        return {schema(seed.header), std::move(seed)};
    }
    std::vector<std::pair<Fork, LightClientUpdate>> updates(Query query) {
        using enum rpc::Protocol;
        std::vector<std::pair<Fork, LightClientUpdate>> results;
        if (query.kind == Query::Range) {
            exchange({LightUpdates, rpc::Range{query.start, query.count}}, [&](rpc::Chunk &chunk) {
                auto &update = std::get<LightClientUpdate>(chunk);
                results.emplace_back(schema(update.attested_header), std::move(update));
            });
        } else {
            auto add = [&](auto &update) {
                auto fork = schema(update.attested_header);
                results.emplace_back(fork, expand_light_update(network.at(fork), std::move(update)));
            };
            if (query.kind == Query::Finality)
                exchange({LightFinality},
                         [&](rpc::Chunk &c) { add(std::get<LightClientFinalityUpdate>(c)); });
            else
                exchange({LightOptimistic},
                         [&](rpc::Chunk &c) { add(std::get<LightClientOptimisticUpdate>(c)); });
        }
        return results;
    }
};

template <class Source>
LightHeads verify_light(Source &source, const Spec &s, const Root &genesis, const Root &trusted, u64 now,
                        std::span<const std::string_view> actions) {
    // Parse the whole plan before contacting the source.
    std::vector<Query> plan;
    for (auto action : actions) {
        auto query = parse_action(action);
        ensure(query.kind != Query::Bootstrap || actions.size() == 1,
               "bootstrap must be the only action");
        plan.push_back(query);
    }
    ensure(s.checks_signatures && s.slots_per_epoch && s.epochs_per_sync_committee_period,
           "invalid light client configuration");
    auto [schema, seed] = source.bootstrap(trusted);
    const auto anchor = seed.header.beacon.slot;
    auto fork_at = [&](u64 at) { return s.fork_at(at / s.slots_per_epoch); };
    auto period = [&](u64 at) { return at / s.slots_per_epoch / s.epochs_per_sync_committee_period; };
    ensure(anchor <= now, "bootstrap is in the future");
    ensure(schema == fork_at(anchor), "wrong bootstrap version");
    LightStore store(s.at(schema), genesis, trusted, seed);
    auto apply = [&](Query query) -> u64 {
        auto updates = source.updates(query);
        if (query.kind == Query::Range)
            ensure(!updates.empty() && updates.size() <= query.count &&
                       (actions.empty() || updates.size() == query.count),
                   "wrong light client update count");
        for (usize i = 0; i < updates.size(); ++i) {
            const auto &[fork, update] = updates[i];
            const auto slot = update.attested_header.beacon.slot;
            ensure(fork == fork_at(slot), "wrong update version");
            if (query.kind == Query::Range)
                ensure(period(slot) == query.start + i, "wrong light client update period");
            store.apply(fork, update, now);
        }
        return updates.size();
    };
    if (plan.empty()) {
        // A peer can return a shorter consecutive prefix. Resume at the first
        // missing period and never skip an absent committee or force finality.
        const auto last = period(now);
        u64 start = period(anchor);
        for (;;) {
            const auto remaining = last - start;
            const auto fetched = apply({Query::Range, start, 1 + std::min<u64>(127, remaining)});
            if (fetched > remaining)
                break;
            start += fetched;
        }
        apply({Query::Finality});
        apply({Query::Optimistic});
    } else
        for (auto query : plan)
            if (query.kind != Query::Bootstrap)
                apply(query);
    return {store.finalized(), store.optimistic()};
}
} // namespace

LightHeads sync_light(const Spec &s, const Root &genesis, const Root &trusted, u64 now, std::string url,
                      bool binary, std::span<const std::string_view> actions, const fs::path &output) {
    HttpSource source(s, genesis, std::move(url), binary);
    auto heads = verify_light(source, s, genesis, trusted, now, actions);
    if (!output.empty())
        source.checkpoint(heads.finalized.beacon, output);
    return heads;
}

LightHeads sync_light_stream(const Spec &s, const Root &genesis, const Root &trusted, u64 now,
                             const fs::path &path, u64 timeout_ms,
                             std::span<const std::string_view> actions) {
    ensure(s.slots_per_epoch, "invalid slots per epoch");
    const auto fork = s.fork_at(now / s.slots_per_epoch);
    ensure(fork < Fork::Izar, "Izar has no sync committee updates");
    ensure(fork >= Fork::Altair, "sync committees require Altair");
    const auto network = s.at(fork);
    StreamSource source(network, genesis, path, timeout_ms);
    return verify_light(source, network, genesis, trusted, now, actions);
}
} // namespace cl
