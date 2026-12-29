// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_req.hpp"
#include "cl/archive_columns.hpp"
#include "cl/range_sync.hpp"
#include "cl/multistream.hpp"
#include <sys/un.h>
#include <climits>
#include <cstring>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>

using namespace cl;
namespace {
using Clock = std::chrono::steady_clock;
bool valid_socket_path(const fs::path &path) {
    return path.has_filename() && path.filename() != "." && path.filename() != ".." &&
           path.native().size() < sizeof(sockaddr_un{}.sun_path);
}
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

// One multistream-select handshake followed by one half-closed request.
class Stream {
    int fd;
    Clock::time_point deadline;
    void ready(short events) const {
        pollfd p{fd, events, 0};
        for (;;) {
            auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
            ensure(left > 0, "range stream timed out");
            int n = poll(&p, 1, int(left));
            if (n < 0 && errno == EINTR)
                continue;
            ensure(n >= 0 && !(p.revents & POLLNVAL), "range stream poll failed");
            ensure(n, "range stream timed out");
            return;
        }
    }
    static bool retry() { return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK; }
    usize read(std::span<u8> dst) const {
        for (;;) {
            ensure(Clock::now() < deadline, "range stream timed out");
            auto n = recv(fd, dst.data(), dst.size(), 0);
            if (n < 0 && retry()) {
                ready(POLLIN);
                continue;
            }
            ensure(n >= 0, "range stream receive failed");
            return usize(n);
        }
    }

  public:
    void read_exact(std::span<u8> dst) const {
        while (!dst.empty()) {
            auto n = read(dst);
            ensure(n, "truncated range stream");
            dst = dst.subspan(n);
        }
    }

    Stream(int socket, Clock::time_point end) : fd(socket), deadline(end) {
        int flags = fcntl(fd, F_GETFL);
        ensure(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0, "nonblocking socket failed");
#ifdef SO_NOSIGPIPE
        int on = 1;
        ensure(setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) == 0, "socket setup failed");
#endif
    }
    void write(View bytes) const {
        while (!bytes.empty()) {
            ensure(Clock::now() < deadline, "range stream timed out");
#ifdef MSG_NOSIGNAL
            auto n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
#else
            auto n = send(fd, bytes.data(), bytes.size(), 0);
#endif
            if (n < 0 && retry()) {
                ready(POLLOUT);
                continue;
            }
            ensure(n > 0, "range stream send failed");
            bytes = bytes.subspan(usize(n));
        }
    }
    void connect_local(const fs::path &path) const {
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        ensure(valid_socket_path(path), "invalid local stream path");
        std::memcpy(address.sun_path, path.c_str(), path.native().size() + 1);
        if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0)
            return;
        ensure(errno == EINPROGRESS, "cannot connect to stream socket");
        ready(POLLOUT);
        int error = 0;
        socklen_t size = sizeof(error);
        ensure(getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && !error,
               "cannot establish local stream");
    }
    void send_request(rpc::Protocol method, View request) const {
        rpc::multistream::select(*this, std::span(&method, 1));
        write(request);
        ensure(shutdown(fd, SHUT_WR) == 0, "cannot finish range request");
    }
    Buffer request(const Spec &s, rpc::Protocol method) const {
        usize limit = 65536;
        if (method == rpc::Protocol::ColumnsByRoot) {
            // A full root list exceeds 64 KiB. Each identifier contributes
            // a list offset, a root, an inner offset and uint64 indices.
            auto width = add(40, multiply(8, s.number_of_columns));
            auto bytes = std::min(s.max_payload_size, multiply(s.max_request_blocks_deneb, width));
            ensure(bytes <= (64u << 20), "invalid column request bound");
            // wire::unframe permits this Snappy expansion after the varint.
            limit = 10 + 32 + bytes + bytes / 6;
        }
        // Keep small requests cheap and read one extra byte to detect overflow.
        Buffer raw(std::min<usize>(128, limit + 1));
        usize size = 0;
        while (size < raw.size()) {
            auto n = read(std::span(raw).subspan(size));
            if (!n)
                break;
            size += n;
            if (size == raw.size() && size <= limit)
                raw.resize(limit + 1);
        }
        ensure(size <= limit, "oversize range request");
        raw.resize(size);
        return raw;
    }
    void responses(rpc::Protocol method, usize maximum, const std::function<void(View)> &receive) const {
        Bytes<1> status;
        Buffer raw;
        while (read(status)) {
            raw.assign(1, status[0]);
            usize limit = 16; // status, fork context and up to ten varint bytes
            auto take = [&](usize n) -> View {
                auto offset = raw.size();
                ensure(n <= limit - offset, "oversize response frame");
                raw.resize(offset + n);
                read_exact(std::span(raw).subspan(offset));
                return View(raw).subspan(offset);
            };
            if (!status[0] && rpc::has_context(method))
                take(4);
            u64 left = 0;
            for (unsigned i = 0;; ++i) {
                auto b = take(1)[0];
                ensure(i < 9 || b <= 1, "response size overflow");
                left |= u64(b & 127) << (7 * i);
                if (!(b & 128))
                    break;
            }
            ensure(left <= (status[0] ? std::min<usize>(maximum, 256) : maximum),
                   "response exceeds payload limit");
            limit = raw.size() + 32 + left + left / 6;
            // Locate the end of one Snappy stream without assuming socket
            // read boundaries. The codec independently checks the frame,
            // decompression, checksums, context and response association.
            while (left) {
                auto header = take(4);
                auto kind = header[0];
                usize size = header[1] | (usize(header[2]) << 8) | (usize(header[3]) << 16);
                auto data = take(size);
                if (kind >= 128)
                    continue;
                ensure(kind <= 1 && size >= 4, "bad Snappy frame");
                u64 count = size - 4;
                if (!kind) {
                    count = 0;
                    for (unsigned i = 0;; ++i) {
                        ensure(i < 5 && 4 + i < size, "invalid Snappy chunk length");
                        auto b = data[4 + i];
                        count |= u64(b & 127) << (7 * i);
                        if (!(b & 128))
                            break;
                    }
                }
                ensure(count <= 65536 && count <= left, "invalid response chunk size");
                left -= count;
            }
            receive(raw);
        }
    }
};

struct ArchivePeer {
    const ArchiveResponder &blocks;
    const Spec &network;
    Root genesis;
    const LightResponder *light = nullptr;
    const ArchiveColumns *columns = nullptr;

    Buffer control(rpc::Protocol method, const Stream &server) const {
        using enum rpc::Protocol;
        // A static archive has no gossip subscriptions, custody or changing
        // metadata. Both metadata versions and Ping use the same sequence.
        constexpr wire::Metadata local{};
        rpc::Request query{method};
        try {
            query = rpc::Request::read(network, method, server.request(network, method));
        } catch (const Invalid &) {
            // There is no decoded request to bind a Response to.
            Buffer error{1}; // InvalidRequest, empty ErrorMessage
            wire::append_message(error, {}, network.max_payload_size);
            return error;
        }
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
        if (method == Ping || method == Goodbye || method == MetadataV2 || method == MetadataV3) {
            server.write(control(method, server));
            return;
        }
        auto input = server.request(network, method);
        auto send = [&](View chunk) { server.write(chunk); };
        if (columns && (method == ColumnsByRoot || method == ColumnsByRange))
            columns->respond(blocks, method, input, send);
        else if (light && std::ranges::find(updates, method) != updates.end())
            light->respond(method, input, send);
        else
            blocks.respond(method, input, send);
    }
};
struct LocalSocket {
    int fd;
    explicit LocalSocket(int value) : fd(value) { ensure(fd >= 0, "cannot open stream socket"); }
    LocalSocket(const LocalSocket &) = delete;
    ~LocalSocket() { close(fd); }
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

void remote(const fs::path &path, rpc::Protocol method, View request,
            const std::function<void(View)> &receive, usize maximum, u64 timeout_ms) {
    LocalSocket socket(::socket(AF_UNIX, SOCK_STREAM, 0));
    Stream client(socket.fd, Clock::now() + std::chrono::milliseconds(timeout_ms));
    client.connect_local(path);
    client.send_request(method, request);
    client.responses(method, maximum, receive);
}

void transfer(const ArchivePeer &peer, rpc::Protocol method, View request,
              const std::function<void(View)> &receive, usize maximum, u64 timeout_ms) {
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
        client.responses(method, maximum, receive);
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
range-sync [options] --serve-fd FD STATE RANGE [RANGE ...]
  --stream-socket PATH     primary Unix socket for negotiated streams
  --column-peer PATH       extra column socket (repeat up to 7 times with
                           --stream-socket and --require-columns)
  --serve-fd FD            serve a checked branch on an inherited Unix listener
  --archive-light          also serve verified light client updates and bootstraps (server only)
  --archive-columns DIR    serve checked data column lists from DIR/SLOT.ssz
  --require-columns FILE   require 64 verified columns per blob bid using KZG setup
  --state-root HASH        trusted starting state root
  --target-slot N          required final block slot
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
  --timeout-ms N           local stream deadline (1..300000, default 30000)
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
        fs::path config, endpoint, column_dir, setup;
        std::optional<int> listener;
        bool collect_light = false;
        std::vector<fs::path> files, column_peers;
        std::optional<Root> trusted, head, state_root;
        std::optional<u64> slot;
        u64 timeout = 30000;
        std::set<std::string_view> seen;
        for (int i = 1; i < argc; ++i) {
            std::string_view flag = argv[i];
            if (!flag.starts_with("-")) {
                files.emplace_back(flag);
                continue;
            }
            ensure(seen.insert(flag).second || flag == "--column-peer", "duplicate option");
            auto value = [&] {
                ensure(++i < argc && argv[i][0],
                       flag == "--column-peer" ? "invalid column peer path" : "missing option value");
                return argv[i];
            };
            if (flag == "--config")
                config = value();
            else if (flag == "--stream-socket")
                endpoint = value();
            else if (flag == "--column-peer") {
                ensure(column_peers.size() < RangeSyncOptions::max_column_peers,
                       "too many column peers");
                auto &path = column_peers.emplace_back(value());
                ensure(valid_socket_path(path) && !path.native().starts_with("--"),
                       "invalid column peer path");
            } else if (flag == "--archive-light")
                collect_light = true;
            else if (flag == "--archive-columns")
                column_dir = value();
            else if (flag == "--require-columns")
                setup = value();
            else if (flag == "--serve-fd") {
                auto fd = number(value());
                ensure(fd >= 3 && fd <= INT_MAX, "invalid Unix listener");
                listener = int(fd);
            } else if (flag == "--state-root")
                trusted = parse_root(value());
            else if (flag == "--target-slot")
                slot = number(value());
            else if (flag == "--target-root")
                head = parse_root(value());
            else if (flag == "--target-state-root")
                state_root = parse_root(value());
            else if (flag == "--out")
                opts.output = value();
            else if (flag == "--archive-dir")
                opts.archive_dir = value();
            else if (flag == "--timeout-ms")
                timeout = number(value());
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
        if (!column_peers.empty()) {
            ensure(!listener && !endpoint.empty() && !setup.empty(),
                   "--column-peer requires --stream-socket and --require-columns in requester mode");
            ensure(valid_socket_path(endpoint), "invalid primary socket for column peers");
            std::set<fs::path> paths{fs::absolute(endpoint).lexically_normal()};
            for (const auto &path : column_peers)
                ensure(paths.insert(fs::absolute(path).lexically_normal()).second,
                       "duplicate column peer path");
        }
        ensure(trusted && head && (endpoint.empty() ? files.size() >= 2 : files.size() == 1),
               "see range-sync --help");
        ensure(!collect_light || listener, "--archive-light requires --serve-fd");
        ensure(column_dir.empty() || endpoint.empty(), "--archive-columns requires local ranges");
        ensure(!endpoint.empty() || column_dir.empty() == setup.empty(),
               "local ranges require --archive-columns and --require-columns together");
        if (listener) {
            ensure(endpoint.empty(), "conflicting stream modes");
            for (auto flag : seen)
                ensure(flag == "--config" || flag == "--serve-fd" || flag == "--archive-light" ||
                           flag == "--archive-columns" || flag == "--require-columns" ||
                           flag == "--threads" || flag == "--target-root" || flag == "--state-root" ||
                           flag == "--timeout-ms",
                       "invalid option for archive server");
        } else
            ensure(state_root && slot, "missing target for range-sync");
        ensure(timeout && timeout <= 300000, "invalid local stream timeout");
        ensure(engine.engine.empty() == engine.secret.empty(), "supply both Engine URL and JWT secret");
        ensure(!engine.engine.empty() || (!engine.update_forkchoice && !engine.bogota_time),
               "execution options require an Engine endpoint");
        auto spec = config.empty() ? Spec{} : read_network(text(config));
        auto initial = read_file(files.front());
        auto state = load_state(spec, initial);
        ensure(listener || *slot > state.slot, "target must be after the checkpoint");
        auto ranges = std::span(files).subspan(1);
        auto protect = [&](const fs::path &source) {
            for (const auto &path : {opts.output, opts.archive_dir}) {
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
            columns.emplace(s, genesis, column_dir, *kzg);
            columns->add(s, state, latest_root(s, state, anchor));
            observe = [&](const Spec &fork, const BeaconState &post, const Root &root, View) {
                columns->add(fork, post, root);
            };
        };
        std::optional<ArchiveResponder> peer;
        if (listener) {
            Buffer{}.swap(initial);
            prepare_columns(spec, *trusted);
            auto *sidecars = columns ? &*columns : nullptr;
            if (collect_light) {
                auto [archive, light] =
                    LightResponder::open(spec, std::move(state), *trusted, *head, ranges, observe);
                serve(*listener, {archive, spec, genesis, &light, sidecars}, timeout);
            } else {
                ArchiveResponder archive(spec, std::move(state), *trusted, *head, ranges, observe);
                serve(*listener, {archive, spec, genesis, nullptr, sidecars}, timeout);
            }
            return 0;
        }
        if (endpoint.empty()) {
            auto source_spec = spec;
            auto source_root = *trusted;
            if (!opts.post_block_state.empty())
                source_root = restore_post_block(source_spec, state, *trusted, opts.post_block_state,
                                                 opts.max_gap);
            prepare_columns(source_spec, source_root);
            peer.emplace(source_spec, std::move(state), source_root, *head, ranges, observe);
            state = load_state(spec, initial);
        }
        Buffer{}.swap(initial);
        auto exchange = [&](rpc::Protocol method, View request,
                            const std::function<void(View)> &receive) {
            if (peer)
                transfer({*peer, spec, genesis, nullptr, columns ? &*columns : nullptr}, method, request,
                         receive, spec.max_payload_size, timeout);
            else
                remote(endpoint, method, request, receive, spec.max_payload_size, timeout);
        };
        for (const auto &path : column_peers)
            opts.column_peers.emplace_back(
                [path, maximum = spec.max_payload_size,
                 timeout](rpc::Protocol method, View request, const std::function<void(View)> &receive) {
                    ensure(method == rpc::Protocol::ColumnsByRoot, "unexpected column peer protocol");
                    remote(path, method, request, receive, maximum, timeout);
                });
        RangeTarget target{*slot, *head, *state_root};
        opts.check_status = true;
        if (!engine.engine.empty())
            opts.execute =
                engine_client(engine, false, engine.update_forkchoice ? &opts.notify : nullptr);
        auto result = sync_range(spec, std::move(state), *trusted, target, exchange, opts);
        std::cout << "slot " << result.state.slot << "\nblock_root " << hex(*head) << "\nstate_root "
                  << hex(*state_root) << "\nblocks " << result.blocks << " envelopes "
                  << result.envelopes << " engine " << (opts.execute ? "enabled" : "unchecked")
                  << "\nexchanges " << result.requests << " peak_buffered_bytes "
                  << result.peak_buffered_bytes << "\n";
        if (opts.require_columns)
            std::cout << "verified_columns " << result.verified_columns << " column_requests "
                      << result.column_requests << "\n";
        if (!opts.column_peers.empty())
            std::cout << "column_fallbacks " << result.column_fallbacks << " rejected_column_responses "
                      << result.rejected_column_responses << "\n";
    } catch (const std::exception &e) {
        std::cerr << "range-sync " << e.what() << "\n";
        return 1;
    }
}
