// SPDX-License-Identifier: GPL-3.0-only
#include "cl/backfill_sync.hpp"
#include "libp2p.hpp"
#include "local_stream.hpp"
#include <charconv>
#include <iostream>
#include <set>

using namespace cl;
namespace {
constexpr auto usage =
    R"(backfill CONFIG STATE STATE_ROOT CHILD_BLOCK CHILD_ROOT BLOCK ENVELOPE [BLOCK ENVELOPE ...]
backfill --stream-socket PATH [--timeout-ms N] [--max-bytes N]
         [--head-peer PATH]... [--envelope-peer PATH]...
         CONFIG STATE STATE_ROOT CHILD_ROOT COUNT
backfill --peer-enr ENR [--allow-loopback] [--current-slot N]
         [--timeout-ms N] [--max-bytes N] CONFIG STATE STATE_ROOT CHILD_ROOT COUNT
  Fetch COUNT parent links (1..127) over negotiated streams.
  Unix mode can add up to seven sockets per role. The primary handles both roles.
  Native mode uses one signed TCP peer over Noise and Yamux or Mplex. Match its fork at
  the trusted registry slot or a later explicit --current-slot. --allow-loopback
  restricts native connections to 127.0.0.1 or ::1.
  Use --max-bytes to lower the 64 MiB total signed SSZ limit.
  Read signed blocks in descending parent order. Use - for a skipped bid only.
  Supply a trusted registry state root and a canonical child block root.
)";
Root root(std::string_view text) {
    ensure(text.starts_with("0x") && text.size() == 66, "expected a 32-byte 0x root");
    return chunk(unhex(text));
}
BeaconBlock read_block(const Spec &network, const fs::path &file) {
    auto raw = read_file(file);
    const auto slot = read_slot(raw, offset_at(raw, 0));
    const auto spec = network.at(network.fork_at(slot / network.slots_per_epoch));
    ensure(spec.has(Fork::Gloas), "expected a Gloas or later block");
    return decode<SignedBeaconBlock>(spec, raw).message;
}
u64 decimal(std::string_view value) {
    u64 n = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, n);
    ensure(parsed.ptr == end && parsed.ec == std::errc{} && n > 0, "expected a positive integer");
    return n;
}
BackfillResult files(const Spec &network, const BeaconState &state, const Root &registry, Root trusted,
                     int argc, char **argv) {
    auto child = read_block(network, argv[4]);
    check_backfill_anchor(network, state, registry, child.slot, trusted);
    BackfillResult result;
    for (int i = 6; i < argc; i += 2) {
        auto parent = read_block(network, argv[i]);
        const auto spec = network.at(network.fork_at(parent.slot / network.slots_per_epoch));
        if (std::string_view(argv[i + 1]) == "-") {
            check_skipped_bid(network, parent, child, trusted);
            ++result.skipped;
        } else {
            const auto envelope = decode<SignedExecutionPayloadEnvelope>(spec, read_file(argv[i + 1]));
            auto status = verify_backfilled_envelope(network, state, parent, child, trusted, envelope);
            if (status == BackfillSignature::Verified)
                ++result.verified;
            else
                ++result.unavailable;
        }
        trusted = child.parent_root;
        child = std::move(parent);
    }
    result.oldest_slot = child.slot;
    result.oldest_root = trusted;
    return result;
}
void check(int argc, char **argv) {
    ensure(argc >= 8, usage);
    const std::string_view mode(argv[1]);
    const bool native = mode == "--peer-enr";
    const bool remote = native || mode == "--stream-socket";
    p2p::Targets targets;
    std::optional<u64> current_slot;
    std::string identity;
    fs::path path;
    std::vector<fs::path> heads, envelopes;
    BackfillOptions options;
    u64 timeout_ms = 30000;
    int first = 1;
    if (remote) {
        if (native)
            targets.records.emplace_back(argv[2]);
        else {
            path = argv[2];
            ensure(valid_socket_path(path) && !path.native().starts_with("--"),
                   "invalid stream socket path");
        }
        first = 3;
        std::set<std::string_view> seen{mode};
        while (first < argc && std::string_view(argv[first]).starts_with("--")) {
            std::string_view flag(argv[first++]);
            ensure(seen.insert(flag).second || flag == "--head-peer" || flag == "--envelope-peer",
                   "duplicate backfill option");
            if (flag == "--allow-loopback") {
                ensure(native, "--allow-loopback requires --peer-enr");
                targets.loopback = true;
                continue;
            }
            ensure(first < argc, usage);
            std::string_view value(argv[first++]);
            if (flag == "--timeout-ms") {
                timeout_ms = decimal(value);
                ensure(timeout_ms <= 300000, "invalid stream timeout");
            } else if (flag == "--current-slot") {
                ensure(native, "--current-slot requires --peer-enr");
                current_slot = decimal(value);
            } else if (flag == "--max-bytes") {
                auto limit = decimal(value);
                ensure(limit <= BackfillOptions::byte_limit, "invalid backfill byte limit");
                options.max_bytes = limit;
            } else if (flag == "--head-peer") {
                ensure(!native, "--head-peer requires --stream-socket");
                ensure(heads.size() < RangeSyncOptions::max_head_peers, "too many head peers");
                heads.emplace_back(value);
            } else if (flag == "--envelope-peer") {
                ensure(!native, "--envelope-peer requires --stream-socket");
                ensure(envelopes.size() < RangeSyncOptions::max_envelope_peers,
                       "too many envelope peers");
                envelopes.emplace_back(value);
            } else
                throw Invalid("unknown backfill option");
        }
        ensure(argc == first + 5, usage);
        auto distinct = [&](const auto &peers, const char *invalid, const char *duplicate) {
            if (peers.empty())
                return;
            std::set<fs::path> paths{fs::absolute(path).lexically_normal()};
            for (const auto &peer : peers) {
                ensure(valid_socket_path(peer) && !peer.native().starts_with("--"), invalid);
                ensure(paths.insert(fs::absolute(peer).lexically_normal()).second, duplicate);
            }
        };
        distinct(heads, "invalid head peer path", "duplicate head peer path");
        distinct(envelopes, "invalid envelope peer path", "duplicate envelope peer path");
    } else {
        ensure(!mode.starts_with("--"), "peer options require --stream-socket or --peer-enr first");
        ensure(argc % 2 == 0, usage);
    }
    auto network = read_network(text(argv[first]));
    ensure(network.checks_signatures && network.slots_per_epoch && network.slots_per_historical_root,
           "invalid backfill network");
    const auto registry = root(argv[first + 2]);
    const auto trusted = root(argv[remote ? first + 3 : 5]);
    const auto state = load_state(network, read_file(argv[first + 1]));
    BackfillResult result;
    if (remote) {
        const auto count = decimal(argv[first + 4]);
        RangeExchange connection;
        RangeExchange exchange = [&](rpc::Protocol method, View request, const auto &receive) {
            if (!native)
                return stream_exchange(path, timeout_ms, network, state.genesis_validators_root,
                                       method, request, receive);
            // sync_backfill authenticates the complete registry before the
            // first exchange. Only then use its genesis root and clock to
            // resolve the single requested peer. Reuse it across both methods.
            if (!connection) {
                auto slot = current_slot.value_or(state.slot);
                ensure(slot >= state.slot, "current slot precedes registry");
                auto epoch = slot / network.slots_per_epoch;
                const auto current = network.at(network.fork_at(epoch));
                auto peers = targets.resolve(current, epoch, state.genesis_validators_root);
                ensure(peers.size() == 1, "expected one backfill peer");
                identity = peers.front().peer_id();
                connection = p2p::requester(peers.front(), targets.loopback, timeout_ms, current,
                                            state.genesis_validators_root, slot);
                const auto schema = network.at(network.fork_at(state.slot / network.slots_per_epoch));
                const auto &cp = state.finalized_checkpoint;
                ensure(state.slot < UINT64_MAX, "invalid registry slot");
                p2p::handshake(connection, current, state.genesis_validators_root, slot,
                               {{}, cp.root, cp.epoch, latest_root(schema, state, registry),
                                state.latest_block_header.slot, state.slot + 1});
            }
            connection(method, request, receive);
        };
        auto fallback = [&](fs::path peer, rpc::Protocol allowed) {
            return [peer, allowed, &network, &state, timeout_ms](rpc::Protocol method, View request,
                                                                const auto &receive) {
                ensure(method == allowed, "unexpected fallback peer protocol");
                stream_exchange(peer, timeout_ms, network, state.genesis_validators_root, method,
                                request, receive);
            };
        };
        for (const auto &peer : heads)
            options.head_peers.emplace_back(fallback(peer, rpc::Protocol::BlocksByHead));
        for (const auto &peer : envelopes)
            options.envelope_peers.emplace_back(fallback(peer, rpc::Protocol::PayloadsByRoot));
        result = sync_backfill(network, state, registry, trusted, count, exchange, options);
    } else
        result = files(network, state, registry, trusted, argc, argv);
    // A broken suffix invalidates the whole walk. Report only after all
    // streams have completed and every requested link has been checked.
    std::cout << "verified " << result.verified << " unavailable " << result.unavailable << " skipped "
              << result.skipped << " oldest_slot " << result.oldest_slot << " oldest_root "
              << hex(result.oldest_root);
    if (remote)
        std::cout << " requests " << result.requests;
    if (native)
        std::cout << "\nlibp2p_peer " << identity;
    auto report = [](std::string_view role, const BackfillAttempts &stats) {
        std::cout << '\n'
                  << role << "_requests " << stats.requests << ' ' << role << "_fallbacks "
                  << stats.fallbacks << " rejected_" << role << "_responses " << stats.rejected;
    };
    if (!heads.empty())
        report("head", result.heads);
    if (!envelopes.empty())
        report("envelope", result.envelopes);
    std::cout << '\n';
}
} // namespace
int main(int argc, char **argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return 0;
    }
    try {
        check(argc, argv);
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "backfill: " << e.what() << '\n';
        return 1;
    }
}
