// SPDX-License-Identifier: GPL-3.0-only
#include "light_sync.hpp"
#include "libp2p.hpp"
#include "local_stream.hpp"
#include "cl/io.hpp"
#include "cl/light_binary.hpp"
#include "cl/light_json.hpp"
#include "cl/node.hpp"
#include "cl/publish.hpp"
#include "light_http.hpp"
#include <charconv>
#include <chrono>
#include <set>
#include <thread>

namespace cl {
namespace {
using std::string;
using std::string_view;

struct Query {
    enum Kind { Bootstrap, Range, Finality, Optimistic } kind;
    u64 start = 0, count = 0;
};
// The same trust anchor, clock and store rules apply to HTTP and all
// socket providers. A copy holds tentative state for an interrupted reply.
struct LightSession {
    const Spec &network;
    const Root &genesis, &trusted;
    u64 now;
    bool explicit_plan;
    std::optional<LightStore> store;

    u64 period(u64 slot) const {
        return slot / network.slots_per_epoch / network.epochs_per_sync_committee_period;
    }
    Fork schema(const LightClientHeader &header) const {
        return network.fork_at(header.beacon.slot / network.slots_per_epoch);
    }
    void bootstrap(Fork fork, const LightClientBootstrap &seed) {
        ensure(seed.header.beacon.slot <= now, "bootstrap is in the future");
        ensure(fork == schema(seed.header), "wrong bootstrap version");
        store.emplace(network.at(fork), genesis, trusted, seed);
    }
    void check_count(Query query, usize count, bool can_resume = false) const {
        if (query.kind == Query::Range)
            ensure(count && count <= query.count &&
                       (can_resume || !explicit_plan || count == query.count),
                   "wrong light client update count");
    }
    void apply(Query query, usize index, Fork fork, const LightClientUpdate &update) {
        ensure(fork == schema(update.attested_header), "wrong update version");
        if (query.kind == Query::Range)
            ensure(period(update.attested_header.beacon.slot) == query.start + index,
                   "wrong light client update period");
        store->apply(fork, update, now);
    }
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
    std::function<u64()> clock_slot;
    Http http;
    Reply get(const string &path) {
        Http::Headers headers;
        auto bytes = http.request(base + "/eth/v1/beacon/light_client/" + path, binary, {}, {}, false,
                                  45000, &headers, max_light_json_bytes);
        light_http::check_type(headers, binary);
        Reply reply{std::move(bytes), {}};
        if (headers.consensus_version)
            reply.version = parse_fork(*headers.consensus_version);
        return reply;
    }

  public:
    HttpSource(const Spec &s, const Root &root, string url, bool ssz, std::function<u64()> clock = {})
        : network(s), genesis(root), base(std::move(url)), binary(ssz), clock_slot(std::move(clock)) {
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
    usize fetch(LightSession &session, Query query) {
        if (query.kind == Query::Bootstrap) {
            auto [fork, seed] = bootstrap(session.trusted);
            if (clock_slot)
                session.now = clock_slot();
            session.bootstrap(fork, seed);
            return 1;
        }
        auto page = updates(query);
        if (clock_slot)
            session.now = clock_slot();
        session.check_count(query, page.size());
        for (usize i = 0; i < page.size(); ++i)
            session.apply(query, i, page[i].first, page[i].second);
        return page.size();
    }
    void checkpoint(const BeaconBlockHeader &header, const fs::path &output) {
        // A moving finalized alias might refer to a newer checkpoint or a
        // missed slot. Ask for the precise post-block state committed here.
        Http::Headers headers;
        auto raw = http.request(base + "/eth/v2/debug/beacon/states/" + hex(header.state_root), true, {},
                                {}, false, 180000, &headers, 512u << 20);
        light_http::check_type(headers, true);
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
    std::vector<RangeExchange> providers;
    std::optional<usize> remaining;
    std::optional<Root> genesis_block;

    static rpc::Request request(Query query, const Root &trusted) {
        using enum rpc::Protocol;
        switch (query.kind) {
        case Query::Bootstrap:
            return {LightBootstrap, trusted};
        case Query::Range:
            return {LightUpdates, rpc::Range{query.start, query.count}};
        case Query::Finality:
            return {LightFinality};
        case Query::Optimistic:
            return {LightOptimistic};
        }
        throw Invalid("invalid light request");
    }
    static void verify(LightSession &session, Query query, std::vector<rpc::Chunk> &page) {
        if (query.kind == Query::Bootstrap) {
            auto &seed = std::get<LightClientBootstrap>(page.front());
            session.bootstrap(session.schema(seed.header), seed);
        } else if (query.kind == Query::Range) {
            for (usize i = 0; i < page.size(); ++i) {
                auto &update = std::get<LightClientUpdate>(page[i]);
                session.apply(query, i, session.schema(update.attested_header), update);
            }
        } else {
            auto add = [&](auto &update) {
                auto fork = session.schema(update.attested_header);
                session.apply(query, 0, fork,
                              expand_light_update(session.network.at(fork), std::move(update)));
            };
            if (query.kind == Query::Finality)
                add(std::get<LightClientFinalityUpdate>(page.front()));
            else
                add(std::get<LightClientOptimisticUpdate>(page.front()));
        }
    }

    // Return zero only when another provider may answer this exact request.
    usize attempt(LightSession &session, Query query, const rpc::Request &q, View bytes,
                  const RangeExchange &exchange) {
        ensure(!remaining || *remaining, "light byte limit exceeded");
        rpc::Response response(session.network, session.genesis, q);
        std::vector<rpc::Chunk> page;
        const bool fallback = providers.size() > 1;
        bool decoding = false, interrupted = false;
        try {
            exchange(q.method, bytes, [&](View packet) {
                // A fully received but invalid object is fatal. Only the
                // transport and explicit peer errors can trigger failover.
                decoding = true;
                auto chunk = response.read(packet, {.remaining = remaining ? &*remaining : nullptr});
                ensure(packet.empty(), "trailing light client response data");
                decoding = false;
                if (auto *error = std::get_if<rpc::Error>(&chunk))
                    throw Invalid("light peer returned error " + std::to_string(error->code));
                page.push_back(std::move(chunk));
            });
            response.finish();
        } catch (const rpc::InvalidResponseHeader &) {
            // A complete invalid header is a protocol failure even when
            // we reject it before reading the rest of the packet.
            throw;
        } catch (const Invalid &) {
            if (decoding || !fallback)
                throw;
            interrupted = true;
        }
        if (fallback && page.empty())
            return 0;
        session.check_count(query, page.size(), fallback);
        if (interrupted) {
            // A reset after a bad signature must not make it retryable.
            // Verify the prefix without committing or refunding any bytes.
            auto provisional = session;
            verify(provisional, query, page);
            return 0;
        }
        verify(session, query, page);
        return page.size();
    }

  public:
    StreamSource(const Spec &s, const Root &genesis, u64 now, const fs::path &path, u64 timeout_ms,
                 const LightStreamOptions &opts)
        : remaining(opts.max_bytes) {
        ensure(timeout_ms && timeout_ms <= 300000, "invalid stream timeout");
        ensure(s.max_payload_size && s.max_payload_size <= (64u << 20), "invalid payload size");
        ensure(!remaining || (*remaining && *remaining <= LightStreamOptions::byte_limit),
               "invalid light byte limit");
        if (opts.peer_enr) {
            ensure(path.empty() && opts.peers.empty(), "cannot mix libp2p and Unix light peers");
            p2p::Targets targets;
            targets.records.push_back(*opts.peer_enr);
            targets.loopback = opts.allow_loopback;
            const auto peers = targets.resolve(s, now / s.slots_per_epoch, genesis);
            ensure(opts.genesis_block && *opts.genesis_block != Root{},
                   "native light sync requires --genesis-block-root");
            genesis_block = opts.genesis_block;
            // Keep one lazy session for all four RPCs. No dial until the
            // action plan has been parsed and the configuration checked.
            providers.push_back(
                p2p::requester(peers.front(), targets.loopback, timeout_ms, s, genesis, now));
            return;
        }
        ensure(!opts.allow_loopback, "--allow-loopback requires --peer-enr");
        ensure(valid_socket_path(path), "invalid stream socket path");
        ensure(opts.peers.size() <= LightStreamOptions::max_extra_peers, "too many light peers");
        auto add = [&](const fs::path &endpoint) {
            providers.emplace_back([endpoint, timeout_ms, &s, genesis](rpc::Protocol method,
                                                                      View request,
                                                                      const auto &receive) {
                stream_exchange(endpoint, timeout_ms, s, genesis, method, request, receive);
            });
        };
        add(path);
        if (opts.peers.empty())
            return;
        if (!remaining)
            remaining = LightStreamOptions::byte_limit;
        std::set<fs::path> paths{fs::absolute(path).lexically_normal()};
        for (const auto &peer : opts.peers) {
            ensure(valid_socket_path(peer) && !peer.native().starts_with("--"),
                   "invalid light peer path");
            ensure(paths.insert(fs::absolute(peer).lexically_normal()).second,
                   "duplicate light peer path");
            add(peer);
        }
    }
    usize fetch(LightSession &session, Query query) {
        if (genesis_block) {
            // A light-only node has no full block history to advertise.
            // Before bootstrap its head is the network's genesis block.
            p2p::handshake(providers.front(), session.network, session.genesis, session.now,
                           {{}, {}, 0, *genesis_block, 0, 1});
            genesis_block.reset();
        }
        usize first = 0, total = 0;
        for (;;) {
            auto q = request(query, session.trusted);
            auto bytes = q.write(session.network);
            // One attempt per provider for the first missing period.
            // A new action or automatic page starts on the primary again.
            usize received = 0;
            for (usize i = 0; i < providers.size(); ++i) {
                auto peer = (first + i) % providers.size();
                received = attempt(session, query, q, bytes, providers[peer]);
                if (received) {
                    first = (peer + 1) % providers.size();
                    break;
                }
            }
            ensure(received, "required light client response unavailable");
            total += received;
            if (providers.size() == 1 || query.kind != Query::Range || received == query.count)
                return total;
            query.start += received;
            query.count -= received;
        }
    }
};

template <class Source>
LightHeads advance_light(Source &source, LightSession &session, bool polling) {
    auto last = session.period(session.now);
    auto start = session.period(session.store->finalized().beacon.slot);
    if (polling) {
        // A new period's first slot cannot have a signed update for that period.
        // Its committee is authenticated by the previous period. Wait for
        // finality to cross the boundary before collecting the following one.
        if (start < last)
            --last;
        else if (session.now)
            last = session.period(session.now - 1);
        if (session.store->has_next_committee())
            start = add(start, 1);
    }
    // A short consecutive prefix resumes at the first missing period.
    while (start <= last) {
        const auto remaining = last - start;
        const auto count = 1 + std::min<u64>(127, remaining);
        const auto fetched = source.fetch(session, {Query::Range, start, count});
        if (fetched > remaining)
            break;
        start += fetched;
    }
    source.fetch(session, {Query::Finality});
    source.fetch(session, {Query::Optimistic});
    return {session.store->finalized(), session.store->optimistic()};
}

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
    LightSession session{s, genesis, trusted, now, !actions.empty(), {}};
    source.fetch(session, {Query::Bootstrap});
    if (plan.empty())
        return advance_light(source, session, false);
    for (auto query : plan)
        if (query.kind != Query::Bootstrap)
            source.fetch(session, query);
    return {session.store->finalized(), session.store->optimistic()};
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

void poll_light(const Spec &s, const Root &genesis, const Root &trusted, u64 now, std::string url,
                bool binary, u64 polls, const fs::path &output,
                const std::function<void(const LightHeads &)> &report) {
    using namespace std::chrono;
    using Clock = steady_clock;
    ensure(s.checks_signatures && s.slots_per_epoch && s.epochs_per_sync_committee_period &&
               s.slot_duration_ms &&
               s.slot_duration_ms <= u64(duration_cast<milliseconds>(Clock::duration::max()).count()) / 2,
           "invalid light client polling configuration");
    LightSession session{s, genesis, trusted, now, false, {}};
    const auto started = Clock::now();
    const milliseconds slot(s.slot_duration_ms);
    auto elapsed = [&] { return duration_cast<milliseconds>(Clock::now() - started); };
    auto clock_slot = [&] { return add(now, u64(elapsed() / slot)); };
    HttpSource source(s, genesis, std::move(url), binary, clock_slot);
    source.fetch(session, {Query::Bootstrap});
    std::optional<LightHeads> previous;
    auto changed = [](const LightHead &a, const LightHead &b) {
        return a.beacon != b.beacon || a.execution != b.execution;
    };
    for (u64 round = 0; round < polls; ++round) {
        if (round) {
            // Keep the original cadence and skip missed ticks after a slow request.
            std::this_thread::sleep_for(slot - elapsed() % slot);
            session.now = clock_slot();
        }
        // An unchanged head still requires fresh validation of both replies.
        // A failure terminates this session before either result is published.
        auto heads = advance_light(source, session, true);
        if (round + 1 == polls && !output.empty())
            source.checkpoint(heads.finalized.beacon, output);
        if (!previous || changed(previous->finalized, heads.finalized) ||
            changed(previous->optimistic, heads.optimistic))
            report(heads);
        previous = heads;
    }
}

LightHeads sync_light_stream(const Spec &s, const Root &genesis, const Root &trusted, u64 now,
                             const fs::path &path, u64 timeout_ms,
                             std::span<const std::string_view> actions, const LightStreamOptions &opts) {
    ensure(s.slots_per_epoch, "invalid slots per epoch");
    const auto epoch = now / s.slots_per_epoch;
    const auto fork = s.fork_at(epoch);
    ensure(fork < Fork::Izar, "Izar has no sync committee updates");
    ensure(fork >= Fork::Altair, "sync committees require Altair");
    const auto network = s.at(fork);
    StreamSource source(network, genesis, now, path, timeout_ms, opts);
    return verify_light(source, network, genesis, trusted, now, actions);
}
} // namespace cl
