// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p.hpp"
#include "cl/light.hpp"
#include "libp2p_mplex.hpp"
#include "libp2p_noise.hpp"
#include "libp2p_yamux.hpp"
#include "local_stream.hpp"
#include "p2p_address.hpp"
#include "peer_cache.hpp"
#include <arpa/inet.h>
#include <memory>
#include <netinet/tcp.h>
#include <set>
#include <variant>

namespace cl::p2p {
namespace {
using namespace stream_detail;

struct Endpoint {
    sockaddr_in v4{};
    sockaddr_in6 v6{};
    bool ipv4;

    Endpoint(const Enr &e, bool loopback) : ipv4(e.ip && e.tcp) {
        ensure(ipv4 || (e.ip6 && (e.tcp6 || e.tcp)), "missing signed TCP endpoint");
        ensure((!e.ip || allowed(*e.ip, loopback)) && (!e.ip6 || allowed(*e.ip6, loopback)),
               "disallowed libp2p address");
        ensure((!e.tcp || e.tcp > 1024) && (!e.tcp6 || e.tcp6 > 1024),
               "disallowed libp2p port");
        if (ipv4) {
            v4.sin_family = AF_INET;
            v4.sin_port = htons(e.tcp);
            std::memcpy(&v4.sin_addr, e.ip->data(), e.ip->size());
        } else {
            v6.sin6_family = AF_INET6;
            v6.sin6_port = htons(e.tcp6 ? e.tcp6 : e.tcp);
            std::memcpy(&v6.sin6_addr, e.ip6->data(), e.ip6->size());
        }
    }
    void connect(int fd, const Stream &stream) const {
        int on = 1;
        ensure(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
                   setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) == 0,
               "libp2p socket setup failed");
        if (ipv4)
            stream.connect_to(reinterpret_cast<const sockaddr *>(&v4), sizeof(v4));
        else
            stream.connect_to(reinterpret_cast<const sockaddr *>(&v6), sizeof(v6));
    }
};

template <class Transport> IO channel(const Transport &transport) {
    return {[&transport](View bytes) { transport.write(bytes); },
            [&transport](std::span<u8> dst) { transport.read_exact(dst); }};
}

template <class Transport>
std::string_view negotiate(const Transport &transport, std::initializer_list<std::string_view> offers) {
    using namespace rpc::multistream;
    Buffer out;
    append_token(out, version);
    bool first = true;
    for (auto protocol : offers) {
        append_token(out, protocol);
        transport.write(out);
        out.clear();
        if (first) {
            ensure(read_token(transport) == version, "wrong libp2p multistream version");
            first = false;
        }
        auto answer = read_token(transport);
        if (answer == protocol)
            return protocol;
        ensure(answer == "na", "unexpected libp2p protocol response");
    }
    throw Invalid("no mutual libp2p transport protocol");
}

// The transport references point to earlier members. Keep this object at
// one address for the session and destroy the layers in the reverse order.
struct Connection {
    using Mux = std::variant<Yamux, Mplex>;
    LocalSocket socket;
    Stream tcp;
    Noise noise;
    Mux mux;

    IO upgrade(const Endpoint &endpoint, const char *&stage) {
        endpoint.connect(socket.fd, tcp);
        stage = "Noise negotiation";
        negotiate(tcp, {"/noise"});
        stage = "Noise handshake";
        return channel(tcp);
    }
    Mux multiplex(const char *&stage) {
        stage = "muxer negotiation";
        if (negotiate(noise, {"/yamux/1.0.0", "/mplex/6.7.0"}) == "/yamux/1.0.0")
            return Mux(std::in_place_type<Yamux>, channel(noise));
        return Mux(std::in_place_type<Mplex>, channel(noise));
    }
    Connection(const Endpoint &endpoint, const Bytes<33> &key, Clock::time_point end,
               const char *&stage)
        : socket(::socket(endpoint.ipv4 ? AF_INET : AF_INET6, SOCK_STREAM, 0)),
          tcp(socket.fd, end), noise(upgrade(endpoint, stage), key), mux(multiplex(stage)) {}
    Connection(const Connection &) = delete;
};

struct Session {
    Endpoint endpoint;
    Bytes<33> key;
    u64 timeout;
    usize maximum;
    std::unique_ptr<Connection> active;
    bool failed = false;

    Session(const Enr &e, bool loopback, u64 timeout_ms, usize payload)
        : endpoint(e, loopback), key(e.public_key), timeout(timeout_ms), maximum(payload) {
        ensure(timeout && timeout <= 300000 && maximum && maximum <= (64u << 20),
               "invalid libp2p request limits");
    }
    void exchange(rpc::Protocol method, View request, const std::function<void(View)> &receive) {
        ensure(!failed, "libp2p connection already failed");
        auto end = Clock::now() + std::chrono::milliseconds(timeout);
        const char *stage = "TCP connect";
        usize replies = 0;
        try {
            if (!active) {
                ensure(method == rpc::Protocol::StatusV1 || method == rpc::Protocol::StatusV2,
                       "first libp2p request must be Status");
                active = std::make_unique<Connection>(endpoint, key, end, stage);
            } else
                active->tcp.set_deadline(end);
            std::visit([&](auto &mux) {
                stage = "RPC negotiation";
                mux.open();
                rpc::multistream::select(mux, std::span(&method, 1));
                stage = "request write";
                mux.write(request);
                mux.close_write();
                stage = "response";
                read_responses(mux, method, maximum, [&](View packet) {
                    receive(packet);
                    ++replies;
                });
            }, active->mux);
        } catch (const Invalid &error) {
            failed = true;
            active.reset();
            throw Invalid(std::string("libp2p ") + stage + " " + std::string(rpc::id(method)) + " " +
                          error.what() + " (accepted chunks " + std::to_string(replies) + ")");
        } catch (...) {
            // Never reconnect under a successful Status from another session.
            failed = true;
            active.reset();
            throw;
        }
    }
};
} // namespace

void Targets::validate() const {
    ensure(ids.empty() == cache.empty(), "use --peer-cache and --peer-id together");
    ensure(records.empty() || ids.empty(), "choose --peer-enr or --peer-id");
    ensure(!loopback || enabled(), "--allow-loopback requires a libp2p peer");
    ensure(records.size() + ids.size() <= 1 + RangeSyncOptions::max_sync_peers,
           "too many libp2p peers");
}

std::vector<Enr> Targets::resolve(const Spec &s, u64 epoch, const Root &genesis) const {
    validate();
    std::vector<Enr> result;
    std::set<Root> used;
    auto add = [&](const Enr &e) {
        ensure(used.insert(e.node_id).second, "duplicate libp2p peer");
        ensure(enr_match(e, s, epoch, genesis) != EnrMatch::Incompatible,
               "incompatible peer fork digest");
        result.push_back(e);
    };
    for (const auto &text : records)
        add(Enr::parse(text));
    if (!ids.empty()) {
        PeerDirectory dir(PeerDirectory::max_capacity);
        peer_cache::Cache snapshot;
        snapshot.open_directory(cache, dir, true);
        std::map<std::string, const Enr *> selected;
        for (const auto *entry : dir.select(PeerRole::Consensus, s, epoch, genesis)) {
            auto id = entry->enr.peer_id();
            if (std::ranges::find(ids, id) != ids.end())
                selected.emplace(id, &entry->enr);
        }
        for (const auto &id : ids) {
            auto it = selected.find(id);
            ensure(it != selected.end(), "unavailable cached consensus peer");
            add(*it->second);
        }
    }
    return result;
}

RangeExchange requester(const Enr &peer, bool loopback, u64 timeout_ms, usize max_payload) {
    auto session = std::make_shared<Session>(peer, loopback, timeout_ms, max_payload);
    return [session](rpc::Protocol method, View request, const std::function<void(View)> &receive) {
        session->exchange(method, request, receive);
    };
}

void handshake(const RangeExchange &peer, const Spec &s, const Root &genesis, u64 now,
               wire::Status local) {
    ensure(s.slots_per_epoch && local.head_slot <= now && local.head_root != Root{},
           "invalid local Status head");
    const auto epoch = now / s.slots_per_epoch;
    local.fork_digest = fork_digest(s, epoch, genesis);
    const bool v2 = s.has(Fork::Fulu);
    if (!v2)
        local.earliest_available_slot.reset();
    const rpc::Request query{v2 ? rpc::Protocol::StatusV2 : rpc::Protocol::StatusV1, local};
    rpc::Response response(s, genesis, query);
    auto request = query.write(s);
    peer(query.method, request, [&](View packet) {
        auto chunk = response.read(packet);
        auto remote = std::get_if<wire::Status>(&chunk);
        ensure(remote && packet.empty(), "expected a single peer Status");
        std::optional<Root> known;
        if (!remote->finalized_epoch)
            known = Root{};
        else if (remote->finalized_epoch == local.finalized_epoch)
            known = local.finalized_root;
        rpc::check_peer(s, genesis, epoch, *remote, known);
        ensure(remote->head_slot <= now &&
                   remote->finalized_epoch <= remote->head_slot / s.slots_per_epoch,
               "invalid peer Status head");
    });
    response.finish();
}
} // namespace cl::p2p
