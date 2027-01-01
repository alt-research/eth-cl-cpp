// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/io.hpp"
#include "cl/multistream.hpp"
#include "cl/support.hpp"
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace cl {
inline bool valid_socket_path(const fs::path &path) {
    return path.has_filename() && path.filename() != "." && path.filename() != ".." &&
           path.native().size() < sizeof(sockaddr_un{}.sun_path);
}

namespace stream_detail {
using Clock = std::chrono::steady_clock;
struct LocalSocket {
    int fd;
    explicit LocalSocket(int value) : fd(value) { ensure(fd >= 0, "cannot open stream socket"); }
    LocalSocket(const LocalSocket &) = delete;
    ~LocalSocket() { close(fd); }
};

// One multistream-select handshake followed by one half-closed request.
class Stream {
    int fd;
    Clock::time_point deadline;
    template <class Timeout = Invalid> void ready(short events) const {
        pollfd p{fd, events, 0};
        for (;;) {
            auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
            int n = left > 0 ? poll(&p, 1, int(left)) : 0;
            if (n < 0 && errno == EINTR)
                continue;
            ensure(n >= 0 && !(p.revents & POLLNVAL), "range stream poll failed");
            if (!n)
                throw Timeout("range stream timed out");
            return;
        }
    }
    static bool retry() { return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK; }
  public:
    void set_deadline(Clock::time_point end) { deadline = end; }
    template <class Reset = Invalid> usize read(std::span<u8> dst) const {
        for (;;) {
            ensure(Clock::now() < deadline, "range stream timed out");
            auto n = recv(fd, dst.data(), dst.size(), 0);
            if (n < 0 && retry()) {
                ready(POLLIN);
                continue;
            }
            if (n < 0 && errno == ECONNRESET)
                throw Reset("range stream receive failed");
            ensure(n >= 0, "range stream receive failed");
            return usize(n);
        }
    }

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
    template <class Reset = Invalid> void write(View bytes) const {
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
            if (n < 0 && (errno == ECONNRESET || errno == EPIPE))
                throw Reset("range stream send failed");
            ensure(n > 0, "range stream send failed");
            bytes = bytes.subspan(usize(n));
        }
    }
    void connect_local(const fs::path &path) const {
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        ensure(valid_socket_path(path), "invalid local stream path");
        std::memcpy(address.sun_path, path.c_str(), path.native().size() + 1);
        connect_to(reinterpret_cast<sockaddr *>(&address), sizeof(address));
    }
    // Only a TCP caller opts into distinguishing a refused or timed-out
    // dial. The steady-state read/write paths always use ordinary Invalid.
    template <class Unavailable = Invalid>
    void connect_to(const sockaddr *address, socklen_t size) const {
        if (connect(fd, address, size) == 0)
            return;
        if (errno == ECONNREFUSED || errno == ETIMEDOUT)
            throw Unavailable("cannot connect to stream socket");
        ensure(errno == EINPROGRESS, "cannot connect to stream socket");
        ready<Unavailable>(POLLOUT);
        int error = 0;
        size = sizeof(error);
        ensure(getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, "cannot establish stream");
        if (error == ECONNREFUSED || error == ETIMEDOUT)
            throw Unavailable("cannot establish stream");
        ensure(!error, "cannot establish stream");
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
        if (size > limit)
            throw rpc::InvalidRequest("oversize range request");
        raw.resize(size);
        return raw;
    }
};

// A Unix socket or a negotiated libp2p stream terminates exactly one RPC
// response. Frame boundaries are independent of transport reads.
template <class Reader>
void read_responses(const Reader &stream, rpc::Protocol method, const Spec &network, const Root &genesis,
                    const std::function<void(View)> &receive, bool *started = nullptr) {
    Bytes<1> status;
    Buffer raw;
    // Adjacent chunks usually share a fork. Keep one set of bounds scoped
    // to this stream, including its genesis, schedule and negotiated method.
    Bytes<4> previous{};
    std::optional<rpc::PayloadBounds> bounds;
    while (stream.read(status)) {
        if (started)
            *started = true;
        raw.assign(1, status[0]);
        usize limit = 16; // status, fork context and up to ten varint bytes
        auto take = [&](usize n) -> View {
            auto offset = raw.size();
            ensure(n <= limit - offset, "oversize response frame");
            raw.resize(offset + n);
            stream.read_exact(std::span(raw).subspan(offset));
            return View(raw).subspan(offset);
        };
        Bytes<4> digest{};
        if (!status[0] && rpc::has_context(method))
            std::copy_n(take(4).begin(), 4, digest.begin());
        u64 left = 0;
        for (unsigned i = 0;; ++i) {
            auto b = take(1)[0];
            ensure(i < 9 || b <= 1, "response size overflow");
            left |= u64(b & 127) << (7 * i);
            if (!(b & 128))
                break;
        }
        const auto maximum = network.max_payload_size;
        ensure(left <= (status[0] ? std::min<u64>(maximum, 256) : maximum),
               "response exceeds payload limit");
        if (!status[0]) {
            if (!bounds || previous != digest) {
                bounds = rpc::response_bounds(method, network, genesis, digest);
                previous = digest;
            }
            if (left < bounds->min || left > bounds->max) {
                const bool handshake =
                    method == rpc::Protocol::StatusV1 || method == rpc::Protocol::StatusV2;
                throw rpc::InvalidResponseHeader(handshake ? "wrong status length"
                                                          : "invalid payload length");
            }
        }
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
} // namespace stream_detail

// Negotiate one protocol on a fresh Unix socket. The timeout covers the
// entire exchange. Each complete frame is borrowed only during receive().
inline void stream_exchange(const fs::path &path, u64 timeout_ms, const Spec &s, const Root &genesis,
                            rpc::Protocol method, View request, const std::function<void(View)> &receive) {
    stream_detail::LocalSocket socket(::socket(AF_UNIX, SOCK_STREAM, 0));
    auto end = stream_detail::Clock::now() + std::chrono::milliseconds(timeout_ms);
    stream_detail::Stream client(socket.fd, end);
    client.connect_local(path);
    client.send_request(method, request);
    stream_detail::read_responses(client, method, s, genesis, receive);
}
} // namespace cl
