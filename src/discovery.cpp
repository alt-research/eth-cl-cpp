// SPDX-License-Identifier: GPL-3.0-only
#include "cl/discovery.hpp"
#include "discovery_messages.hpp"
#include "discovery_session.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <openssl/rand.h>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <unistd.h>

namespace cl::discovery {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono;

// A signed claim is not permission to route to a local or special-use
// destination. Loopback runs use a disjoint policy for both seed and replies.
bool allowed(const Bytes<4> &ip, bool loopback) {
    const auto [a, b, c, d] = ip;
    if (loopback)
        return ip == Bytes<4>{127, 0, 0, 1};
    return a && a != 10 && a != 127 && a < 224 &&
           !(a == 100 && b >= 64 && b <= 127) && !(a == 169 && b == 254) &&
           !(a == 172 && b >= 16 && b <= 31) &&
           !(a == 192 && (b == 168 || (!b && (c == 0 || c == 2)) || (b == 88 && c == 99))) &&
           !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
           !(a == 203 && !b && c == 113);
}
bool allowed(const Bytes<16> &ip, bool loopback) {
    if (loopback)
        return ip.back() == 1 && std::all_of(ip.begin(), ip.end() - 1, [](u8 b) { return !b; });
    // Only global unicast. Exclude 2001::/23, documentation and 6to4.
    return (ip[0] & 0xe0) == 0x20 &&
           !(ip[0] == 0x20 && ip[1] == 1 && (ip[2] < 2 || (ip[2] == 0x0d && ip[3] == 0xb8))) &&
           !(ip[0] == 0x20 && ip[1] == 2) &&
           !(ip[0] == 0x3f && (ip[1] & 0xf0) == 0xf0);
}
void check_endpoint(const Enr &e, bool loopback) {
    ensure((e.ip && e.udp) || (e.ip6 && (e.udp6 || e.udp)), "missing discovery endpoint");
    ensure((!e.ip || allowed(*e.ip, loopback)) && (!e.ip6 || allowed(*e.ip6, loopback)),
           "disallowed discovery address");
    ensure((!e.udp || e.udp > 1024) && (!e.udp6 || e.udp6 > 1024), "disallowed discovery port");
}

struct Datagram {
    int fd = -1;
    Clock::time_point deadline;
    explicit Datagram(Clock::time_point end) : deadline(end) {}
    Datagram(const Datagram &) = delete;
    ~Datagram() {
        if (fd >= 0)
            close(fd);
    }
    void bind_peer(const Enr &e) {
        sockaddr_in addr4{};
        sockaddr_in6 addr6{};
        const sockaddr *addr;
        socklen_t len;
        if (e.ip && e.udp) {
            addr4.sin_family = AF_INET;
            addr4.sin_port = htons(e.udp);
            std::memcpy(&addr4.sin_addr, e.ip->data(), e.ip->size());
            addr = reinterpret_cast<const sockaddr *>(&addr4);
            len = sizeof(addr4);
        } else {
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port = htons(e.udp6 ? e.udp6 : e.udp);
            std::memcpy(&addr6.sin6_addr, e.ip6->data(), e.ip6->size());
            addr = reinterpret_cast<const sockaddr *>(&addr6);
            len = sizeof(addr6);
        }
        // A connected datagram socket filters replies by both source IP and port.
        fd = socket(addr->sa_family, SOCK_DGRAM, 0);
        ensure(fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
                   fcntl(fd, F_SETFL, O_NONBLOCK) == 0 && connect(fd, addr, len) == 0,
               "cannot connect discovery socket");
    }
    void wait(short events) const {
        pollfd p{fd, events, 0};
        for (;;) {
            auto left = ceil<milliseconds>(deadline - Clock::now()).count();
            ensure(left > 0, "discovery timeout");
            auto n = poll(&p, 1, int(left));
            if (n < 0 && errno == EINTR)
                continue;
            ensure(n != 0 && Clock::now() < deadline, "discovery timeout");
            ensure(n == 1 && (p.revents & events), "discovery transport error");
            return;
        }
    }
    void write(View packet) const {
        ensure(packet.size() >= 63 && packet.size() <= 1280, "invalid discovery datagram length");
        for (;;) {
            wait(POLLOUT);
            auto n = send(fd, packet.data(), packet.size(), 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                continue;
            ensure(n == ssize_t(packet.size()), "cannot send discovery packet");
            return;
        }
    }
    Buffer read() const {
        // One extra byte distinguishes an oversized datagram on both Linux
        // and macOS, even if the kernel discards the remainder.
        Buffer packet(1281);
        for (;;) {
            wait(POLLIN);
            auto n = recv(fd, packet.data(), packet.size(), 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                continue;
            ensure(n >= 63 && n <= 1280, "invalid discovery datagram length");
            packet.resize(usize(n));
            return packet;
        }
    }
};
} // namespace

Result lookup(std::string_view seed, const Query &query) {
    ensure(query.timeout_ms && query.timeout_ms <= 10000, "discovery timeout must be 1..10000 ms");
    const auto end = Clock::now() + milliseconds(query.timeout_ms);
    const auto remote = Enr::parse(seed);
    check_endpoint(remote, query.loopback_only);
    Bytes<8> ping_id{}, find_id{};
    ensure(RAND_bytes(ping_id.data(), ping_id.size()) == 1 &&
               RAND_bytes(find_id.data(), find_id.size()) == 1 && ping_id != find_id,
           "discovery request ID generation failed");
    auto request = findnode(find_id, query.distances);
    Session session(remote);
    Datagram udp(end);
    udp.bind_peer(remote);
    udp.write(session.initiate());
    udp.write(session.handshake(udp.read(), ping(ping_id, 1)));
    Result result;
    result.node_id = remote.node_id;
    result.sequence = read_pong(session.open(udp.read()), ping_id);
    ensure(result.sequence >= remote.sequence, "stale discovery PONG");
    udp.write(session.seal(request));

    std::set<Root> seen;
    usize expected = 0;
    do {
        auto batch = read_nodes(session.open(udp.read()), find_id, result.node_id, query.distances);
        ensure(!expected || expected == batch.total, "inconsistent NODES total");
        expected = batch.total;
        ensure(!batch.records.empty() || expected == 1, "empty multipart NODES response");
        for (auto &[record, text] : batch.records) {
            check_endpoint(record, query.loopback_only);
            ensure(seen.insert(record.node_id).second, "duplicate discovery identity");
            ensure(record.node_id != session.id(), "reflected discovery identity");
            if (record.node_id == result.node_id)
                ensure(record.sequence >= result.sequence, "stale discovery record");
            // SigP discv5 adds its own record separately from the 16
            // neighbors. Only the authenticated responder gets that slot.
            ensure(seen.size() - seen.count(remote.node_id) <= 16, "too many discovery results");
            result.records.push_back(std::move(text));
        }
        ++result.packets;
    } while (result.packets < expected);
    if (std::ranges::find(query.distances, 0) != query.distances.end())
        ensure(seen.contains(remote.node_id), "missing requested peer identity");
    ensure(Clock::now() < end, "discovery timeout");
    return result;
}
} // namespace cl::discovery
