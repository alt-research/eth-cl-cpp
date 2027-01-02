// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_req.hpp"
#include "cl/archive_columns.hpp"
#include "cl/beacon_http.hpp"
#include "cl/gossipsub.hpp"
#include "cl/range_sync.hpp"
#include "attempt_log.hpp"
#include "libp2p.hpp"
#include "local_stream.hpp"
#include <sys/un.h>
#include <climits>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <iostream>
#include <set>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>

using namespace cl;
namespace {
using stream_detail::Clock;
using stream_detail::LocalSocket;
using stream_detail::Stream;

// Native transport classifies resets before the first response byte.
// Keep Status, proof, and other RPC failures out of the data retry path.
struct DataDisconnected : RangeDisconnected {
    using RangeDisconnected::RangeDisconnected;
};

struct SocketPair {
    int fd[2];
    SocketPair() { ensure(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0, "cannot create local stream"); }
    SocketPair(const SocketPair &) = delete;
    ~SocketPair() {
        if (fd[0] >= 0)
            close(fd[0]);
        if (fd[1] >= 0)
            close(fd[1]);
    }
};

struct ArchivePeer {
    const ArchiveResponder &blocks;
    Root genesis;
    const LightResponder *light = nullptr;
    const ArchiveColumns *columns = nullptr;

    Buffer control(rpc::Protocol method, View input) const {
        using enum rpc::Protocol;
        const auto &network = blocks.network_spec();
        // A static archive has no gossip subscriptions, custody or changing
        // metadata. Both metadata versions and Ping use the same sequence.
        constexpr wire::Metadata local{};
        auto query = rpc::Request::read(network, method, input);
        rpc::Response response(network, genesis, std::move(query));
        Buffer reply;
        if (method == MetadataV2 || method == MetadataV3)
            reply = response.write(local);
        else
            // Acknowledge Goodbye with zero as in Lodestar. Closing this
            // one-shot stream has no effect on the listener or other peers.
            reply = response.write(method == Ping ? local.seq_number : u64{0});
        response.finish();
        return reply;
    }
    void respond(const Stream &server) const {
        using enum rpc::Protocol;
        const auto &network = blocks.network_spec();
        // Keep optional protocols together so a normal archive peer rejects them
        // during negotiation and the requester can offer a different method.
        constexpr std::array base{
            StatusV1,        StatusV2,       Ping,         Goodbye,         MetadataV2,
            MetadataV3,      BlocksByRange,  BlocksByRoot, PayloadsByRange, PayloadsByRoot,
            BlocksByRangeV1, BlocksByRootV1, BlocksByHead};
        constexpr std::array updates{LightBootstrap, LightUpdates, LightFinality, LightOptimistic};
        std::array<rpc::Protocol, base.size() + updates.size() + 2> methods;
        auto end = std::copy(base.begin(), base.end(), methods.begin());
        if (light)
            end = std::copy(updates.begin(), updates.end(), end);
        if (columns) {
            *end++ = ColumnsByRoot;
            *end++ = ColumnsByRange;
        }
        auto method = rpc::multistream::negotiate(server, std::span(methods.begin(), end));
        try {
            auto input = server.request(network, method);
            auto send = [&](View chunk) { server.write(chunk); };
            if (method == Ping || method == Goodbye || method == MetadataV2 || method == MetadataV3)
                send(control(method, input));
            else if (columns && (method == ColumnsByRoot || method == ColumnsByRange))
                columns->respond(blocks, method, input, send);
            else if (light && std::ranges::find(updates, method) != updates.end())
                light->respond(method, input, send);
            else
                blocks.respond(method, input, send);
        } catch (const rpc::InvalidRequest &) {
            // No request was accepted. Emit a terminal error without a fork
            // digest so a malformed request cannot look like an empty range.
            Buffer error{1};
            wire::append_message(error, {}, network.max_payload_size);
            server.write(error);
        }
    }
};
// Require an inherited Unix stream listener. This never creates a network
// listener, manages a peer identity, or removes a caller's socket path.
void serve(int fd, const ArchivePeer &peer, u64 timeout_ms) {
    sockaddr_un address{};
    socklen_t size = sizeof(address);
    ensure(getsockname(fd, reinterpret_cast<sockaddr *>(&address), &size) == 0 &&
               address.sun_family == AF_UNIX,
           "expected Unix listener");
    int type = 0;
    size = sizeof(type);
    ensure(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) == 0 && type == SOCK_STREAM,
           "expected stream socket");
    // Darwin's AF_UNIX sockets reject SO_ACCEPTCONN with ENOPROTOOPT.
#ifdef __APPLE__
    ensure(listen(fd, 8) == 0, "expected listening stream socket");
#else
    int listening = 0;
    ensure(getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &size) == 0 && listening,
           "expected listening stream socket");
#endif
    std::cout << "archive ready\n" << std::flush;
    for (;;) {
        int next = accept(fd, nullptr, nullptr);
        if (next < 0 && errno == EINTR)
            continue;
        LocalSocket socket(next);
        try {
            peer.respond(Stream(socket.fd, Clock::now() + std::chrono::milliseconds(timeout_ms)));
        } catch (const Invalid &e) {
            std::cerr << "archive stream " << e.what() << "\n";
        }
    }
}

void transfer(const ArchivePeer &peer, rpc::Protocol method, View request,
              const std::function<void(View)> &receive, u64 timeout_ms) {
    SocketPair sockets;
    auto end = Clock::now() + std::chrono::milliseconds(timeout_ms);
    Stream client(sockets.fd[0], end), server(sockets.fd[1], end);
    std::exception_ptr failure;
    std::thread worker([&] {
        try {
            peer.respond(server);
        } catch (...) {
            failure = std::current_exception();
        }
        // Close the peer endpoint before joining, including when a
        // responder throws. The client must observe a real EOF.
        close(std::exchange(sockets.fd[1], -1));
    });
    try {
        client.send_request(method, request);
        stream_detail::read_responses(client, method, peer.blocks.network_spec(), peer.genesis,
                                      receive);
    } catch (...) {
        // Drop the client endpoint before joining. A pending write on
        // Darwin can otherwise poll until the full deadline after shutdown.
        close(std::exchange(sockets.fd[0], -1));
        worker.join();
        throw;
    }
    worker.join();
    if (failure)
        std::rethrow_exception(failure);
}

Root parse_root(std::string_view value) {
    auto data = unhex(value);
    ensure(data.size() == 32, "expected 32-byte root");
    return chunk(data);
}
u64 number(std::string_view value) {
    u64 n = 0;
    auto end = value.data() + value.size();
    auto result = std::from_chars(value.data(), end, n);
    ensure(result.ec == std::errc{} && result.ptr == end, "invalid numeric argument");
    return n;
}
void usage() {
    std::cout << R"(range-sync [options] STATE RANGE [RANGE ...]
range-sync [options] --stream-socket PATH STATE
range-sync [options] --peer-enr ENR [--peer-enr ENR ...] STATE
range-sync [options] --peer-cache DIR [--peer-id ID ...] STATE
range-sync [options] --serve-fd FD STATE RANGE [RANGE ...]
  --peer-enr ENR           signed TCP peer for Noise with Yamux or Mplex
  --peer-cache DIR         select compatible TCP peers from beacon-peers (default up to 8)
  --peer-limit N           reserve 2..64 automatic candidates for deferred custody retries
  --peer-id ID             cached libp2p ID (up to 8 peers, in Status order)
  --peer-attempt-log FILE  reserve selected cache IDs before dialing
  --reserve-on-dial        log custody peers only before their first exchange
  --allow-loopback         restrict native libp2p to 127.0.0.1 or ::1
  --stream-socket PATH     primary Unix socket for negotiated streams
  --sync-peer PATH         alternative primary if Status fails (repeat up to
                           7 times with --stream-socket)
  --range-peer PATH        extra forward block socket (repeat up to 7 times
                           with --stream-socket, without --by-head)
  --head-peer PATH         extra ancestry socket (repeat up to 7 times with
                           --stream-socket and --by-head)
  --envelope-peer PATH     extra by-root envelope socket (repeat up to 7 times
                           with --stream-socket)
  --column-peer PATH       extra column socket (repeat up to 7 times with
                           --stream-socket and --require-columns)
  --serve-fd FD            serve a checked branch on an inherited Unix listener
  --archive-light          also serve verified light client updates and bootstraps (server only)
  --archive-columns DIR    serve checked data column lists from DIR/SLOT.ssz
  --archive-column-bytes N limit retained sidecar bytes (default 64 MiB, max 512 MiB)
  --require-columns FILE   verify 64 columns per blob-bearing block or selected bid
  --retry-columns          fill short by-root responses from additional signed custodians
  --column-range-slots N   group Fulu columns by slot (1..128 slots per request)
                           (forward Req/Resp with --require-columns)
  --retry-ranges           preflight spare Status peers for Fulu block and
                           column ranges (requires --column-range-slots)
  --defer-reserves         dial each spare on failure only (with --retry-ranges)
  --column-source URL      retrieve SSZ columns from one Beacon API by block root
                           (remote requester with --require-columns, no --column-peer)
  --recover-columns        repair a partial HTTP set with verified spare columns
  --column-indices LIST    64 distinct comma-separated indices in 0..127,
                           or custody for signed native peer assignments
                           (default 0..63, requires --require-columns)
  --state-root HASH        trusted starting state root
  --peer-finality          verify a sync committee proof from the selected peer
  --attested-head          replay through the peer proof's unfinalized signed head
  --max-attested-lag N     require the signed head within N slots of the clock at selection
  --finalized-out FILE     also save the proven restart state (requires --attested-head and --out)
  --split-finality         separate proof service from block and column peers
  --proof-peers N          reserve first N split proof candidates (1..7, default 1)
  --proof-batches N        try up to N automatic selections on proof service exhaustion
                           (1..3, default 1, requires --peer-attempt-log)
  --retry-data-batch       use remaining proof batches on a pre-response block or
                           column range disconnect (no Engine, forward sync only)
  --finality-rounds N      commit 1..16 consecutive signed ranges with fresh native peers
                           with --attested-head, require --finalized-out and append .2, .3, ... to both paths
                           (requires automatic split selection, attempt log and --out)
  --finality-source URL    instead verify the proof from a separate Beacon API
                           (all require a clock and replace all --target-* flags)
  --target-slot N          required final block slot
  --current-slot N         trusted negotiation clock at or after the selected tip
                           (remote requester or --serve-fd)
  --wall-clock             derive current slot from checkpoint genesis and local time
                           (remote requester only, incompatible with --current-slot)
  --target-root HASH       required final block root
  --target-state-root HASH required final state root
  --config FILE            network config.yaml (default mainnet)
  --out FILE               atomically save the checked SSZ state
  --archive-dir DIR        save the received branch in a separate archive
  --post-block-state FILE  verify the bid before missed slots in the checkpoint
  --by-head                download ancestry backwards from the trusted head
  --slots-per-request N    block window (1..128, default 16)
  --max-gap N              maximum gap from the latest block (default 8192)
  --max-buffered-bytes N   queued SSZ cap (default 64 MiB)
  --timeout-ms N           per-stream deadline (1..300000, default 30000)
  --dial-timeout-ms N      limit native TCP, Noise and mux setup within the stream deadline
  --threads N              verification workers
  --execution-endpoint URL --execution-jwt-secret FILE
  --bogota-time SEC        require Engine V6 from this execution timestamp
  --update-forkchoice      update the EL head after checked sync
)";
}
} // namespace

int main(int argc, char *argv[]) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            usage();
            return 0;
        }
        RangeSyncOptions opts;
        Options engine;
        p2p::Targets targets;
        targets.allow_cache_selection = true;
        fs::path config, endpoint, column_dir, setup, attempt_path;
        std::string column_source, proof_source;
        std::optional<int> listener;
        bool collect_light = false, wall_clock = false, custody = false, retry_data_batch = false;
        std::vector<fs::path> files, sync_peers, column_peers, head_peers, envelope_peers, range_peers;
        std::optional<Root> trusted, head, state_root;
        std::optional<u64> slot;
        u64 timeout = 30000, dial_timeout = 0;
        u64 proof_batches = 1, finality_rounds = 1;
        usize peer_limit = 1 + RangeSyncOptions::max_sync_peers;
        usize archive_column_bytes = ArchiveColumns::default_bytes;
        std::set<std::string_view> seen;
        for (int i = 1; i < argc; ++i) {
            std::string_view flag = argv[i];
            if (!flag.starts_with("-")) {
                files.emplace_back(flag);
                continue;
            }
            ensure(seen.insert(flag).second || flag == "--peer-enr" || flag == "--peer-id" ||
                       flag == "--column-peer" || flag == "--head-peer" ||
                       flag == "--envelope-peer" || flag == "--range-peer" || flag == "--sync-peer",
                   "duplicate option");
            auto value = [&](const char *error = "missing option value") {
                ensure(++i < argc && argv[i][0], error);
                return argv[i];
            };
            auto add_peer = [&](auto &peers, usize limit, const char *too_many, const char *bad_path) {
                ensure(peers.size() < limit, too_many);
                auto &path = peers.emplace_back(value(bad_path));
                ensure(valid_socket_path(path) && !path.native().starts_with("--"), bad_path);
            };
            if (flag == "--config")
                config = value();
            else if (flag == "--stream-socket")
                endpoint = value();
            else if (flag == "--peer-enr")
                targets.records.emplace_back(value());
            else if (flag == "--peer-cache")
                targets.cache = value();
            else if (flag == "--peer-limit") {
                auto count = number(value());
                ensure(count >= 2 && count <= 1 + RangeSyncOptions::max_deferred_peers,
                       "--peer-limit must be 2..64");
                peer_limit = count;
            } else if (flag == "--peer-id")
                targets.ids.emplace_back(value());
            else if (flag == "--peer-attempt-log")
                attempt_path = value();
            else if (flag == "--reserve-on-dial")
                continue;
            else if (flag == "--allow-loopback")
                targets.loopback = true;
            else if (flag == "--wall-clock")
                wall_clock = true;
            else if (flag == "--peer-finality")
                opts.peer_finality = true;
            else if (flag == "--attested-head")
                opts.attested_head = true;
            else if (flag == "--max-attested-lag")
                opts.max_attested_lag = number(value());
            else if (flag == "--split-finality")
                opts.split_finality = true;
            else if (flag == "--retry-data-batch")
                retry_data_batch = true;
            else if (flag == "--proof-peers") {
                auto count = number(value());
                ensure(count && count <= RangeSyncOptions::max_sync_peers,
                       "--proof-peers must be 1..7");
                opts.proof_peers = count;
            } else if (flag == "--proof-batches") {
                proof_batches = number(value());
                ensure(proof_batches && proof_batches <= 3, "--proof-batches must be 1..3");
            } else if (flag == "--finality-rounds") {
                finality_rounds = number(value());
                ensure(finality_rounds && finality_rounds <= 16, "--finality-rounds must be 1..16");
            } else if (flag == "--finality-source")
                proof_source = value();
            else if (flag == "--sync-peer")
                add_peer(sync_peers, RangeSyncOptions::max_sync_peers, "too many sync peers",
                         "invalid sync peer path");
            else if (flag == "--column-peer")
                add_peer(column_peers, RangeSyncOptions::max_column_peers, "too many column peers",
                         "invalid column peer path");
            else if (flag == "--head-peer")
                add_peer(head_peers, RangeSyncOptions::max_head_peers, "too many head peers",
                         "invalid head peer path");
            else if (flag == "--range-peer")
                add_peer(range_peers, RangeSyncOptions::max_range_peers, "too many range peers",
                         "invalid range peer path");
            else if (flag == "--envelope-peer")
                add_peer(envelope_peers, RangeSyncOptions::max_envelope_peers, "too many envelope peers",
                         "invalid envelope peer path");
            else if (flag == "--archive-light")
                collect_light = true;
            else if (flag == "--archive-columns")
                column_dir = value();
            else if (flag == "--archive-column-bytes") {
                const auto bytes = number(value());
                ensure(bytes && bytes <= ArchiveColumns::max_bytes,
                       "--archive-column-bytes must be 1..536870912");
                archive_column_bytes = bytes;
            } else if (flag == "--require-columns")
                setup = value();
            else if (flag == "--retry-columns")
                opts.retry_columns = true;
            else if (flag == "--retry-ranges")
                opts.retry_ranges = true;
            else if (flag == "--defer-reserves")
                opts.defer_reserves = true;
            else if (flag == "--column-range-slots") {
                opts.column_range_slots = number(value());
                ensure(opts.column_range_slots && opts.column_range_slots <= 128,
                       "--column-range-slots must be 1..128");
            } else if (flag == "--column-source")
                column_source = checked_beacon_base(value(), "invalid --column-source URL");
            else if (flag == "--recover-columns")
                opts.recover_columns = true;
            else if (flag == "--column-indices") {
                std::string_view indices = value();
                custody = indices == "custody";
                if (!custody)
                    opts.column_indices = parse_column_indices(indices);
            } else if (flag == "--serve-fd") {
                auto fd = number(value());
                ensure(fd >= 3 && fd <= INT_MAX, "invalid Unix listener");
                listener = int(fd);
            } else if (flag == "--state-root")
                trusted = parse_root(value());
            else if (flag == "--target-slot")
                slot = number(value());
            else if (flag == "--current-slot")
                opts.current_slot = number(value());
            else if (flag == "--target-root")
                head = parse_root(value());
            else if (flag == "--target-state-root")
                state_root = parse_root(value());
            else if (flag == "--out")
                opts.output = value();
            else if (flag == "--finalized-out")
                opts.finalized_output = value();
            else if (flag == "--archive-dir")
                opts.archive_dir = value();
            else if (flag == "--timeout-ms")
                timeout = number(value());
            else if (flag == "--dial-timeout-ms")
                dial_timeout = number(value());
            else if (flag == "--max-gap")
                opts.max_gap = number(value());
            else if (flag == "--post-block-state")
                opts.post_block_state = value();
            else if (flag == "--by-head")
                opts.by_head = true;
            else if (flag == "--slots-per-request")
                opts.slots_per_request = number(value());
            else if (flag == "--max-buffered-bytes")
                opts.max_buffered_bytes = number(value());
            else if (flag == "--threads") {
                auto n = number(value());
                ensure(n <= 256, "too many threads");
                set_threads(unsigned(n));
            } else if (flag == "--execution-endpoint")
                engine.engine = value();
            else if (flag == "--execution-jwt-secret")
                engine.secret = value();
            else if (flag == "--bogota-time")
                engine.bogota_time = number(value());
            else if (flag == "--update-forkchoice")
                engine.update_forkchoice = true;
            else
                throw Invalid("unknown option");
        }
        targets.validate();
        ensure(attempt_path.empty() || !targets.cache.empty(), "--peer-attempt-log requires --peer-cache");
        ensure(!targets.enabled() || (!listener && endpoint.empty()), "conflicting stream modes");
        const bool remote = targets.enabled() || !endpoint.empty();
        if (seen.contains("--dial-timeout-ms"))
            ensure(targets.enabled() && dial_timeout && dial_timeout <= timeout,
                   "--dial-timeout-ms requires native peers and 1..--timeout-ms");
        ensure(!seen.contains("--archive-column-bytes") || !column_dir.empty(),
               "--archive-column-bytes requires --archive-columns");
        const bool reserve_on_dial = seen.contains("--reserve-on-dial");
        if (reserve_on_dial)
            ensure(targets.automatic() && custody && !attempt_path.empty() &&
                       (opts.defer_reserves || opts.retry_columns),
                   "--reserve-on-dial requires automatic --peer-cache, --peer-attempt-log, "
                   "--column-indices custody and either --defer-reserves or --retry-columns");
        if (seen.contains("--peer-limit")) {
            ensure(targets.automatic() && custody && opts.defer_reserves && !attempt_path.empty(),
                   "--peer-limit requires automatic --peer-cache, --peer-attempt-log, "
                   "--column-indices custody and --defer-reserves");
            ensure(!opts.split_finality || peer_limit >= opts.proof_peers + 2,
                   "--peer-limit must leave two data candidates after proof selection");
        }
        ensure(!opts.defer_reserves || opts.retry_ranges, "--defer-reserves requires --retry-ranges");
        ensure(!opts.retry_columns || (custody && !opts.column_range_slots),
               "--retry-columns requires --column-indices custody without --column-range-slots");
        ensure(!opts.retry_ranges || (opts.column_range_slots && range_peers.empty() &&
                                       (targets.enabled() || !sync_peers.empty())),
               "--retry-ranges requires --column-range-slots and alternative Status peers without "
               "--range-peer");
        ensure(!opts.column_range_slots || (remote && !listener && !setup.empty() && !opts.by_head &&
                                            column_source.empty() && column_peers.empty()),
               "--column-range-slots requires a forward requester with --require-columns and "
               "no --column-peer or --column-source");
        const bool prove = opts.peer_finality || opts.split_finality || !proof_source.empty();
        const auto candidate_path = opts.output;
        const auto restart_path = opts.finalized_output;
        auto round_path = [](const fs::path &path, u64 round) {
            return round == 1 ? path : fs::path(path.string() + "." + std::to_string(round));
        };
        if (!opts.finalized_output.empty()) {
            ensure(opts.attested_head && !opts.output.empty(),
                   "--finalized-out requires --attested-head and --out");
            std::set<fs::path> outputs;
            for (u64 round = 1; round <= finality_rounds; ++round) {
                for (const auto &base : {candidate_path, restart_path}) {
                    auto path = round_path(base, round);
                    ensure(!fs::exists(fs::symlink_status(path)), "attested replay requires a new output path");
                    auto dest = fs::weakly_canonical(fs::absolute(path));
                    ensure(outputs.insert(dest).second, "finalized and candidate output paths must differ");
                    ensure(attempt_path.empty() || dest != fs::weakly_canonical(fs::absolute(attempt_path)),
                           "peer attempt log aliases input or output");
                    if (!opts.archive_dir.empty()) {
                        auto archive = fs::weakly_canonical(fs::absolute(opts.archive_dir));
                        auto rel = dest.lexically_relative(archive);
                        ensure(!rel.empty() && *rel.begin() == "..", "checkpoint must be outside archive directory");
                    }
                }
            }
        }
        ensure(!opts.max_attested_lag || (opts.attested_head && *opts.max_attested_lag),
               "--max-attested-lag requires --attested-head and a positive slot count");
        if (opts.attested_head) {
            ensure((opts.peer_finality || opts.split_finality) && !engine.update_forkchoice &&
                       (!seen.contains("--finality-rounds") || !opts.finalized_output.empty()),
                   "--attested-head requires peer finality without --update-forkchoice "
                   "and --finalized-out for --finality-rounds");
            ensure(opts.output.empty() || !fs::exists(fs::symlink_status(opts.output)),
                   "--attested-head requires a new output path");
        }
        ensure(opts.split_finality || !seen.contains("--proof-peers"),
               "--proof-peers requires --split-finality");
        ensure(!seen.contains("--proof-batches") ||
                   (opts.split_finality && targets.automatic() && !attempt_path.empty()),
               "--proof-batches requires --split-finality, automatic --peer-cache and --peer-attempt-log");
        ensure(!retry_data_batch || (proof_batches > 1 && !opts.by_head && engine.engine.empty() &&
                                     range_peers.empty() && column_peers.empty() && column_source.empty() &&
                                     envelope_peers.empty()),
               "--retry-data-batch requires --proof-batches 2 or 3 and forward native sync without an Engine");
        ensure(!seen.contains("--finality-rounds") ||
                   (opts.split_finality && targets.automatic() && !attempt_path.empty() &&
                    !opts.output.empty() && (wall_clock || (targets.loopback && opts.current_slot))),
               "--finality-rounds requires --split-finality, automatic --peer-cache, --peer-attempt-log, "
               "--out and --wall-clock (or --current-slot on loopback)");
        if (opts.split_finality)
            ensure(!opts.peer_finality && proof_source.empty() &&
                       (targets.automatic() || targets.records.size() + targets.ids.size() > opts.proof_peers ||
                        sync_peers.size() >= opts.proof_peers),
                   "--split-finality requires a separate block peer and no other proof source");
        if (prove) {
            ensure(remote && !listener && !(opts.peer_finality && !proof_source.empty()) &&
                       (wall_clock || opts.current_slot) && !slot && !head && !state_root &&
                       opts.post_block_state.empty(),
                   "--peer-finality, --split-finality or --finality-source requires remote requester, one clock, "
                   "no explicit target and no --post-block-state");
            if (!proof_source.empty())
                opts.read_finality = finality_reader(proof_source, {});
        }
        ensure(!wall_clock || (remote && !listener && !opts.current_slot),
               "--wall-clock requires a remote requester without --current-slot");
        ensure(column_source.empty() ||
                   (remote && !listener && !setup.empty() && column_peers.empty()),
               "--column-source requires a remote requester with --require-columns and no --column-peer");
        ensure(!opts.recover_columns || !column_source.empty(),
               "--recover-columns requires --column-source");
        ensure(!custody || (targets.enabled() && column_source.empty()),
               "--column-indices custody requires native peers without --column-source");
        ensure(!(custody || opts.column_indices) || (!listener && !setup.empty()),
               "--column-indices requires --require-columns in requester mode");
        if (opts.current_slot) {
            ensure(listener || remote, "--current-slot requires --stream-socket or --serve-fd or a peer");
            ensure(!slot || *opts.current_slot >= *slot, "current slot precedes target");
        }
        std::set<fs::path> alternatives;
        if (!sync_peers.empty()) {
            ensure(!listener && !endpoint.empty(),
                   "--sync-peer requires --stream-socket in requester mode");
            ensure(valid_socket_path(endpoint), "invalid primary socket for sync peers");
            alternatives.insert(fs::absolute(endpoint).lexically_normal());
            for (const auto &path : sync_peers)
                ensure(alternatives.insert(fs::absolute(path).lexically_normal()).second,
                       "duplicate sync peer path");
        }
        auto distinct = [&](const auto &peers, const char *error) {
            auto paths = alternatives;
            paths.insert(fs::absolute(endpoint).lexically_normal());
            for (const auto &path : peers)
                ensure(paths.insert(fs::absolute(path).lexically_normal()).second, error);
        };
        if (!head_peers.empty()) {
            ensure(!listener && !endpoint.empty() && opts.by_head,
                   "--head-peer requires --stream-socket and --by-head in requester mode");
            ensure(valid_socket_path(endpoint), "invalid primary socket for head peers");
            distinct(head_peers, "duplicate head peer path");
        }
        if (!range_peers.empty()) {
            ensure(!listener && !endpoint.empty() && !opts.by_head,
                   "--range-peer requires --stream-socket in forward requester mode");
            ensure(valid_socket_path(endpoint), "invalid primary socket for range peers");
            distinct(range_peers, "duplicate range peer path");
        }
        if (!envelope_peers.empty()) {
            ensure(!listener && !endpoint.empty(),
                   "--envelope-peer requires --stream-socket in requester mode");
            ensure(valid_socket_path(endpoint), "invalid primary socket for envelope peers");
            distinct(envelope_peers, "duplicate envelope peer path");
        }
        if (!column_peers.empty()) {
            ensure(!listener && !endpoint.empty() && !setup.empty(),
                   "--column-peer requires --stream-socket and --require-columns in requester mode");
            ensure(valid_socket_path(endpoint), "invalid primary socket for column peers");
            distinct(column_peers, "duplicate column peer path");
        }
        ensure(trusted && (head || prove) && (remote ? files.size() == 1 : files.size() >= 2),
               "see range-sync --help");
        ensure(!collect_light || listener, "--archive-light requires --serve-fd");
        ensure(column_dir.empty() || !remote, "--archive-columns requires local ranges");
        ensure(remote || column_dir.empty() == setup.empty(),
               "local ranges require --archive-columns and --require-columns together");
        if (listener) {
            ensure(endpoint.empty(), "conflicting stream modes");
            for (auto flag : seen)
                ensure(flag == "--config" || flag == "--serve-fd" || flag == "--archive-light" ||
                           flag == "--archive-columns" || flag == "--archive-column-bytes" ||
                           flag == "--require-columns" ||
                           flag == "--threads" || flag == "--target-root" || flag == "--state-root" ||
                           flag == "--timeout-ms" || flag == "--current-slot",
                       "invalid option for archive server");
        } else
            ensure(prove || (state_root && slot), "missing target for range-sync");
        ensure(timeout && timeout <= 300000, "invalid local stream timeout");
        ensure(engine.engine.empty() == engine.secret.empty(), "supply both Engine URL and JWT secret");
        ensure(!engine.engine.empty() || (!engine.update_forkchoice && !engine.bogota_time),
               "execution options require an Engine endpoint");
        auto spec = config.empty() ? Spec{} : read_network(text(config));
        auto state = load_state_file(spec, files.front());
        if (wall_clock) {
            opts.slot_clock = [origin = state.genesis_time, duration = spec.slot_duration_ms] {
                using namespace std::chrono;
                auto ms = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
                ensure(ms >= 0 && u64(ms) / 1000 >= origin && duration, "invalid range slot clock");
                return (u64(ms) - origin * 1000) / duration;
            };
        }
        ensure(listener || prove || *slot > state.slot, "target must be after the checkpoint");
        auto ranges = std::span(files).subspan(1);
        auto protect = [&](const fs::path &source) {
            for (const auto &path : {opts.output, opts.finalized_output, opts.archive_dir}) {
                if (path.empty())
                    continue;
                auto absolute = fs::absolute(path);
                auto dest = fs::weakly_canonical(absolute.parent_path()) / absolute.filename();
                auto relative = dest.lexically_normal().lexically_relative(source);
                ensure(!relative.empty() && *relative.begin() == "..", "output inside source ranges");
            }
        };
        for (const auto &range : ranges)
            protect(fs::canonical(range).parent_path());
        if (!column_dir.empty())
            protect(fs::canonical(column_dir));
        if (!targets.cache.empty())
            protect(fs::canonical(targets.cache));
        if (!attempt_path.empty()) {
            const auto log = fs::weakly_canonical(fs::absolute(attempt_path));
            for (const auto &file : {files.front(), config, setup, engine.secret,
                                     opts.post_block_state, opts.output, opts.finalized_output})
                ensure(file.empty() || log != fs::weakly_canonical(fs::absolute(file)),
                       "peer attempt log aliases input or output");
            for (const auto &dir : {targets.cache, opts.archive_dir}) {
                if (dir.empty())
                    continue;
                auto relative = log.lexically_relative(fs::weakly_canonical(fs::absolute(dir)));
                ensure(!relative.empty() && *relative.begin() == "..",
                       "peer attempt log inside peer cache or archive");
            }
        }
        const auto genesis = state.genesis_validators_root;
        std::optional<Kzg> kzg;
        if (!setup.empty())
            opts.require_columns = &kzg.emplace(setup);
        std::optional<ArchiveColumns> columns;
        ArchiveResponder::Replay observe;
        auto prepare_columns = [&](const Spec &s, const Root &anchor) {
            if (column_dir.empty())
                return;
            ensure(hash_tree_root(s, state) == anchor, "archive trusted state root mismatch");
            columns.emplace(s, genesis, column_dir, *kzg, archive_column_bytes);
            columns->add(s, state, latest_root(s, state, anchor));
            observe = [&](const Spec &fork, const BeaconState &post, const Root &root, View raw) {
                columns->add(fork, post, root, raw);
            };
        };
        std::optional<ArchiveResponder> peer;
        if (listener) {
            prepare_columns(spec, *trusted);
            auto *sidecars = columns ? &*columns : nullptr;
            if (collect_light) {
                auto [archive, light] = LightResponder::open(spec, std::move(state), *trusted, *head,
                                                             ranges, observe, opts.current_slot);
                serve(*listener, {archive, genesis, &light, sidecars}, timeout);
            } else {
                ArchiveResponder archive(spec, std::move(state), *trusted, *head, ranges, observe,
                                         opts.current_slot);
                serve(*listener, {archive, genesis, nullptr, sidecars}, timeout);
            }
            return 0;
        }
        if (!remote) {
            auto source_spec = spec;
            auto source_root = *trusted;
            if (!opts.post_block_state.empty())
                source_root = restore_post_block(source_spec, state, *trusted, opts.post_block_state,
                                                 opts.max_gap);
            prepare_columns(source_spec, source_root);
            peer.emplace(source_spec, std::move(state), source_root, *head, ranges, observe);
            // The responder consumed the first state. Stream the checkpoint
            // again for the requester, which checks the trusted root itself.
            state = load_state_file(spec, files.front());
        }
        RangeExchange exchange = [&](rpc::Protocol method, View request,
                                     const std::function<void(View)> &receive) {
            if (peer)
                transfer({*peer, genesis, nullptr, columns ? &*columns : nullptr}, method, request,
                         receive, timeout);
            else
                stream_exchange(endpoint, timeout, spec, genesis, method, request, receive);
        };
        std::vector<Enr> peers;
        peer_cache::AttemptLog attempt_log;
        std::vector<std::shared_ptr<p2p::gossipsub::RemoteSubscriptions>> subscriptions;
        auto select_batch = [&](u64 round) {
            ensure(spec.slots_per_epoch, "invalid epoch length");
            auto now = opts.slot_clock ? opts.slot_clock() : opts.current_slot.value_or(slot.value_or(0));
            auto epoch = now / spec.slots_per_epoch;
            auto network = spec.at(spec.fork_at(epoch));
            using Selection = p2p::Targets::Selection;
            auto policy = !custody ? Selection::Consensus
                          : opts.split_finality ? Selection::ProofThenCustody
                                                : Selection::Custody;
            auto custody_rounds = opts.defer_reserves ? finality_rounds - round + 1 : 1;
            peers = targets.resolve(network, epoch, genesis, policy, opts.proof_peers,
                                    attempt_log.ids, peer_limit, custody_rounds);
            if (custody) {
                const auto usable = targets.automatic() ? enr_custody_eligible : enr_explicit_custody_hint;
                for (usize i = 0; i < peers.size(); ++i) {
                    if (opts.split_finality && i < opts.proof_peers) {
                        opts.peer_custody.emplace_back();
                        continue;
                    }
                    const auto &peer = peers[i];
                    ensure(usable(peer, network, epoch, genesis), "invalid peer custody metadata");
                    opts.peer_custody.push_back(custody_mask(network, peer.node_id,
                                                             *peer.custody_group_count));
                }
            }
            ensure(!opts.split_finality || peers.size() > opts.proof_peers,
                   "--split-finality requires a separate block peer and no other proof source");
            for (usize i = 0; i < peers.size(); ++i) {
                auto topics = std::make_shared<p2p::gossipsub::RemoteSubscriptions>(network, genesis, epoch);
                subscriptions.push_back(topics);
                // One inbound GossipSub v1.1 stream per authenticated peer.
                // No local subscriptions, publications or custody claims.
                auto mesh = [topics, claimed = false]() mutable -> p2p::InboundStream {
                    ensure(!claimed, "duplicate inbound subscription stream");
                    claimed = true;
                    return [topics](View input, bool eof) -> p2p::InboundReply {
                        topics->receive(input, eof);
                        return {{}, eof};
                    };
                };
                auto rpc = p2p::requester(peers[i], targets.loopback, timeout, network, genesis, now,
                                         opts.slot_clock, std::move(mesh), dial_timeout);
                if (retry_data_batch && i >= opts.proof_peers) {
                    rpc = [send = std::move(rpc)](rpc::Protocol method, View bytes,
                                                  const std::function<void(View)> &receive) {
                        try {
                            send(method, bytes, receive);
                        } catch (const RangeDisconnected &failure) {
                            if (method == rpc::Protocol::BlocksByRange || method == rpc::Protocol::ColumnsByRange)
                                throw DataDisconnected(failure.what());
                            throw;
                        }
                    };
                }
                if (reserve_on_dial) {
                    // Copies of a requester share a single lazy session. Persist
                    // the identity once, before even a failed connection attempt.
                    auto pending = std::make_shared<bool>(true);
                    rpc = [pending, &attempt_log, peer = peers[i], send = std::move(rpc)](
                              rpc::Protocol method, View bytes, const std::function<void(View)> &receive) {
                        if (*pending) {
                            try {
                                attempt_log.reserve(std::span(&peer, 1));
                            } catch (const Invalid &error) {
                                // A storage error must never trigger peer failover.
                                throw std::runtime_error(error.what());
                            }
                            *pending = false;
                        }
                        send(method, bytes, receive);
                    };
                }
                if (!i)
                    exchange = std::move(rpc);
                else
                    opts.sync_peers.emplace_back(std::move(rpc));
            }
        };
        if (targets.enabled()) {
            attempt_log.load(attempt_path);
            select_batch(1);
        }
        auto fallback = [&](const fs::path &path, std::optional<rpc::Protocol> allowed) {
            return [path, allowed, timeout, &spec, genesis](rpc::Protocol method, View request,
                                                           const std::function<void(View)> &receive) {
                ensure(!allowed || method == *allowed, "unexpected fallback peer protocol");
                stream_exchange(path, timeout, spec, genesis, method, request, receive);
            };
        };
        for (const auto &path : sync_peers)
            opts.sync_peers.emplace_back(fallback(path, std::nullopt));
        for (const auto &path : column_peers)
            opts.column_peers.emplace_back(fallback(path, rpc::Protocol::ColumnsByRoot));
        if (!column_source.empty())
            opts.column_source = [&](const Root &root, std::span<const u64> indices, usize limit) {
                return beacon_columns(column_source, root, indices, limit, long(timeout));
            };
        for (const auto &path : head_peers)
            opts.head_peers.emplace_back(fallback(path, rpc::Protocol::BlocksByHead));
        for (const auto &path : range_peers)
            opts.range_peers.emplace_back(fallback(path, rpc::Protocol::BlocksByRange));
        for (const auto &path : envelope_peers)
            opts.envelope_peers.emplace_back(fallback(path, rpc::Protocol::PayloadsByRoot));
        RangeTarget target = prove ? RangeTarget{} : RangeTarget{*slot, *head, *state_root};
        opts.check_status = true;
        if (opts.retry_ranges || opts.retry_columns || opts.proof_peers > 1)
            opts.rejected_peer = [](usize index, rpc::Protocol method, u64 first, u64 count,
                                    std::string_view why) {
                std::cerr << "rejected_peer " << index << " protocol " << rpc::id(method)
                          << " start " << first << " count " << count << " reason "
                          << why.substr(0, 512) << "\n";
            };
        if (!engine.engine.empty())
            opts.execute =
                engine_client(engine, false, engine.update_forkchoice ? &opts.notify : nullptr);
        auto disconnect = [&] {
            exchange = {};
            opts.sync_peers.clear();
            opts.peer_custody.clear();
            subscriptions.clear();
        };
        // The default reserves even unused fallback peers before sync.
        auto run = [&](const fs::path &checkpoint, u64 round) {
            for (u64 batch = 1;; ++batch) {
                if (!reserve_on_dial)
                    attempt_log.reserve(peers);
                try {
                    return sync_range(spec, std::move(state), *trusted, target, exchange, opts);
                } catch (const ProofPeersExhausted &failure) {
                    if (batch == proof_batches)
                        throw;
                    std::cerr << "exhausted_proof_batch " << batch << " reason "
                              << std::string_view(failure.what()).substr(0, 512) << "\n";
                } catch (const DataDisconnected &failure) {
                    if (!retry_data_batch || batch == proof_batches)
                        throw;
                    std::cerr << "disconnected_data_batch " << batch << " reason "
                              << std::string_view(failure.what()).substr(0, 512) << "\n";
                }
                // No outputs were committed. Discard the entire partial
                // replay and all sessions. Recheck the same anchor root
                // and obtain a new signed proof before accepting any data.
                disconnect();
                state = load_state_file(spec, checkpoint);
                select_batch(round);
            }
        };
        auto report = [&](const RangeSyncResult &result) {
            if (prove) {
                ensure(result.finality.has_value(), "missing verified range finality");
                const auto &cert = *result.finality;
                slot = cert.header.slot;
                head = hash_tree_root(spec, cert.header);
                state_root = cert.header.state_root;
                std::cout << "verified_finality " << *slot << " " << hex(*head) << " signature_slot "
                          << cert.signature_slot << " participants " << cert.participants << "\n";
                if (result.attested) {
                    if (!opts.finalized_output.empty())
                        std::cout << "finalized_state_root " << hex(*state_root) << "\n";
                    slot = result.attested->slot;
                    head = result.attested->block;
                    state_root = result.attested->state;
                    std::cout << "attested_head " << *slot << " " << hex(*head) << " unfinalized\n";
                }
            }
            std::cout << "slot " << result.state.slot << "\nblock_root " << hex(*head) << "\nstate_root "
                      << hex(*state_root) << "\nblocks " << result.blocks << " envelopes "
                      << result.envelopes << " engine " << (opts.execute ? "enabled" : "unchecked")
                      << "\nexchanges " << result.requests << " peak_buffered_bytes "
                      << result.peak_buffered_bytes << "\n";
            if (!peers.empty() && result.finality_peer && *result.finality_peer != result.selected_peer)
                std::cout << "libp2p_finality_peer " << peers.at(*result.finality_peer).peer_id() << "\n";
            if (!peers.empty()) {
                std::cout << "libp2p_peer " << peers.at(result.selected_peer).peer_id() << "\n";
                const auto &topics = *subscriptions.at(result.selected_peer);
                if (topics.frames())
                    std::cout << "libp2p_remote_topics " << topics.size() << " frames " << topics.frames()
                              << "\n";
            }
            if (!opts.sync_peers.empty() || !peers.empty())
                std::cout << "status_requests " << result.status_requests << " selected_peer "
                          << result.selected_peer << "\n";
            if (custody) {
                const auto &indices = result.custody_indices.value();
                std::cout << "custody_indices ";
                for (usize i = 0; i < indices.size(); ++i)
                    std::cout << (i ? "," : "") << indices[i];
                std::cout << "\ncustody_providers " << result.custody_providers.size() << "\n";
            }
            if (opts.require_columns)
                std::cout << "verified_columns " << result.verified_columns << " column_requests "
                          << result.column_requests << "\n";
            if (!opts.column_peers.empty() || opts.retry_ranges || opts.retry_columns)
                std::cout << "column_fallbacks " << result.column_fallbacks << " rejected_column_responses "
                          << result.rejected_column_responses << "\n";
            if (!opts.head_peers.empty())
                std::cout << "head_requests " << result.head_requests << " head_fallbacks "
                          << result.head_fallbacks << " rejected_head_responses "
                          << result.rejected_head_responses << "\n";
            if (!opts.range_peers.empty() || opts.retry_ranges || opts.retry_columns)
                std::cout << "range_requests " << result.range_requests << " range_fallbacks "
                          << result.range_fallbacks << " rejected_range_responses "
                          << result.rejected_range_responses << "\n";
            for (usize i = 0; i < result.contributions.size(); ++i) {
                const auto &entry = result.contributions[i];
                if (!entry.blocks && !entry.columns)
                    continue;
                std::cout << "range_provider " << i << " blocks " << entry.blocks << " columns "
                          << entry.columns;
                if (!peers.empty())
                    std::cout << " peer_id " << peers.at(i).peer_id();
                std::cout << "\n";
            }
            if (!opts.envelope_peers.empty())
                std::cout << "envelope_requests " << result.envelope_requests << " envelope_fallbacks "
                          << result.envelope_fallbacks << " rejected_envelope_responses "
                          << result.rejected_envelope_responses << "\n";
        };

        SignerPoints signers;
        if (finality_rounds > 1)
            opts.signers = &signers;
        auto checkpoint = files.front();
        for (u64 round = 1;; ++round) {
            if (round > 1 && opts.attested_head) {
                opts.output = round_path(candidate_path, round);
                opts.finalized_output = round_path(restart_path, round);
            }
            auto result = run(checkpoint, round);
            report(result);
            if (finality_rounds > 1)
                std::cout << "finality_round " << round << " cached_signers " << signers.size()
                          << std::endl;
            if (round == finality_rounds)
                break;
            disconnect();
            // The output just committed by sync_range is the only anchor
            // for the next round, including a retry after proof exhaustion.
            trusted = result.finality->header.state_root;
            if (opts.attested_head) {
                opts.previous_attested_slot = result.attested.value().slot;
                checkpoint = opts.finalized_output;
                // Release the unfinalized state before decoding the restart
                // file. The signer cache checks full keys across branches.
                result.state = {};
                state = load_state_file(spec, checkpoint);
            } else {
                checkpoint = opts.output;
                state = std::move(result.state);
            }
            spec.fork = spec.fork_at(state.slot / spec.slots_per_epoch);
            if (wall_clock) {
                // Give peers three slots in the next signature epoch to
                // publish the next update. Never wait on a stale response.
                const auto signature = result.finality->signature_slot;
                const auto next = add(multiply(add(signature / spec.slots_per_epoch, 1),
                                               spec.slots_per_epoch), 3);
                const auto now = opts.slot_clock();
                ensure(now >= signature, "range clock precedes verified signature");
                if (now < next) {
                    auto delay = multiply(next - now, spec.slot_duration_ms);
                    ensure(delay <= 3600000, "excessive finality wait");
                    std::this_thread::sleep_for(std::chrono::milliseconds(delay));
                    ensure(opts.slot_clock() >= next, "range clock moved backwards between rounds");
                }
            }
            select_batch(round + 1);
        }
    } catch (const std::exception &e) {
        std::cerr << "range-sync " << e.what() << "\n";
        return 1;
    }
}
