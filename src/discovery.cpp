// SPDX-License-Identifier: GPL-3.0-only
#include "cl/discovery.hpp"
#include "discovery_messages.hpp"
#include "discovery_session.hpp"
#include "p2p_address.hpp"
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

void check_timeout(u64 ms) {
    ensure(ms && ms <= 10000, "discovery timeout must be 1..10000 ms");
}

void check_endpoint(const Enr &e, bool loopback) {
    ensure((e.ip && e.udp) || (e.ip6 && (e.udp6 || e.udp)), "missing discovery endpoint");
    ensure((!e.ip || p2p::allowed(*e.ip, loopback)) && (!e.ip6 || p2p::allowed(*e.ip6, loopback)),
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

bool allowed_seed(const Enr &e, bool loopback) {
    try {
        check_endpoint(e, loopback);
        return true;
    } catch (const Invalid &) {
        return false;
    }
}

bool contains_endpoint(std::span<const Enr> contacts, const Enr &candidate) {
    // Match Datagram::bind_peer, including the IPv6 port fallback.
    return std::ranges::any_of(contacts, [&](const Enr &e) {
        if (candidate.ip && candidate.udp)
            return e.ip == candidate.ip && e.udp == candidate.udp;
        return !(e.ip && e.udp) && e.ip6 == candidate.ip6 &&
               (e.udp6 ? e.udp6 : e.udp) == (candidate.udp6 ? candidate.udp6 : candidate.udp);
    });
}

std::vector<Enr> checked_seeds(std::span<const std::string> seeds, const Query &query) {
    ensure(!seeds.empty() && seeds.size() <= max_seeds, "invalid discovery seed count");
    check_timeout(query.timeout_ms);
    std::vector<Enr> records;
    std::set<Root> identities;
    for (const auto &text : seeds) {
        auto e = Enr::parse(text);
        check_endpoint(e, query.loopback_only);
        ensure(identities.insert(e.node_id).second, "duplicate discovery seed identity");
        ensure(!contains_endpoint(records, e), "duplicate discovery seed endpoint");
        records.push_back(std::move(e));
    }
    return records;
}

Result lookup(std::string_view seed, const Query &query) {
    check_timeout(query.timeout_ms);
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
        for (auto &[record, text] : batch.records) {
            check_endpoint(record, query.loopback_only);
            ensure(seen.insert(record.node_id).second, "duplicate discovery identity");
            ensure(record.node_id != session.id(), "reflected discovery identity");
            if (record.node_id == result.node_id)
                ensure(record.sequence >= result.sequence, "stale discovery record");
            // SigP discv5 adds its own record separately from the 16
            // neighbors. Only the authenticated responder gets that slot.
            ensure(seen.size() - seen.count(remote.node_id) <= max_neighbors,
                   "too many discovery results");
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
