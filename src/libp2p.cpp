// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p.hpp"
#include "cl/gossipsub.hpp"
#include "cl/light.hpp"
#include "libp2p_control.hpp"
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

    static const char *problem(const Enr &e, bool loopback) {
        if (!(e.ip && e.tcp) && !(e.ip6 && (e.tcp6 || e.tcp)))
            return "missing signed TCP endpoint";
        if ((e.ip && !allowed(*e.ip, loopback)) || (e.ip6 && !allowed(*e.ip6, loopback)))
            return "disallowed libp2p address";
        if ((e.tcp && e.tcp <= 1024) || (e.tcp6 && e.tcp6 <= 1024))
            return "disallowed libp2p port";
        return nullptr;
    }

    Endpoint(const Enr &e, bool loopback) : ipv4(e.ip && e.tcp) {
        if (auto error = problem(e, loopback))
            throw Invalid(error);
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
            stream.connect_to<RangeConnectUnavailable>(reinterpret_cast<const sockaddr *>(&v4), sizeof(v4));
        else
            stream.connect_to<RangeConnectUnavailable>(reinterpret_cast<const sockaddr *>(&v6), sizeof(v6));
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

// Only the plaintext preface can establish that the remote endpoint
// vanished without replying. A single inbound byte ends that distinction.
struct Greeting {
    const Stream &tcp;
    mutable bool started = false;
    void write(View bytes) const {
        if (started)
            tcp.write(bytes);
        else
            tcp.write<RangeGreetingClosed>(bytes);
    }
    void read_exact(std::span<u8> dst) const {
        if (!started && !dst.empty()) {
            auto n = tcp.read<RangeGreetingClosed>(dst);
            if (!n)
                throw RangeGreetingClosed("closed before multistream greeting");
            started = true;
            dst = dst.subspan(n);
        }
        tcp.read_exact(dst);
    }
};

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
        negotiate(Greeting{tcp}, {"/noise"});
        stage = "Noise handshake";
        return channel(tcp);
    }
    Mux multiplex(const char *&stage, InboundFactory incoming, bool streaming) {
        stage = "muxer negotiation";
        if (negotiate(noise, {"/yamux/1.0.0", "/mplex/6.7.0"}) == "/yamux/1.0.0")
            return Mux(std::in_place_type<Yamux>, channel(noise), std::move(incoming), streaming);
        return Mux(std::in_place_type<Mplex>, channel(noise), std::move(incoming), streaming);
    }
    Connection(const Endpoint &endpoint, const Bytes<33> &key, Clock::time_point end,
               const char *&stage, const Spec &network, const Root &genesis, u64 now,
               rpc::Protocol method, View request, const std::function<u64()> &slot_clock,
               const InboundFactory &mesh)
        : socket(::socket(endpoint.ipv4 ? AF_INET : AF_INET6, SOCK_STREAM, 0)),
          tcp(socket.fd, end), noise(upgrade(endpoint, stage), key),
          mux(multiplex(stage, control_streams(network, genesis, now, method, request,
                                              noise.local_identity(), slot_clock, mesh),
                        bool(mesh))) {}
    Connection(const Connection &) = delete;
};

struct Session {
    Endpoint endpoint;
    Bytes<33> key;
    u64 timeout, dial_timeout = 0;
    Spec network;
    Root genesis;
    u64 now;
    std::function<u64()> slot_clock;
    InboundFactory mesh;
    std::unique_ptr<Connection> active;
    bool failed = false;

    Session(const Enr &e, bool loopback, u64 timeout_ms, const Spec &s, const Root &root, u64 slot)
        : endpoint(e, loopback), key(e.public_key), timeout(timeout_ms), network(s), genesis(root),
          now(slot) {
        ensure(timeout && timeout <= 300000 && s.max_payload_size && s.max_payload_size <= (64u << 20),
               "invalid libp2p request limits");
    }
    void exchange(rpc::Protocol method, View request, const std::function<void(View)> &receive) {
        ensure(!failed, "libp2p connection already failed");
        const auto start = Clock::now();
        const auto end = start + std::chrono::milliseconds(timeout);
        const char *stage = "TCP connect";
        usize replies = 0;
        bool started = false;
        try {
            if (!active) {
                ensure(method == rpc::Protocol::StatusV1 || method == rpc::Protocol::StatusV2,
                       "first libp2p request must be Status");
                // Bound TCP, Noise and mux setup together. A fast connection
                // leaves the rest of the original stream budget for Status.
                const auto dial_end = dial_timeout ? start + std::chrono::milliseconds(dial_timeout) : end;
                active = std::make_unique<Connection>(endpoint, key, dial_end, stage, network, genesis,
                                                      now, method, request, slot_clock, mesh);
            }
            active->tcp.set_deadline(end);
            std::visit([&](auto &mux) {
                stage = "RPC negotiation";
                if constexpr (std::is_same_v<std::remove_reference_t<decltype(mux)>, Yamux>) {
                    using enum rpc::Protocol;
                    const bool bulk = method == BlocksByRange || method == BlocksByHead ||
                                      method == PayloadsByRange || method == ColumnsByRange ||
                                      method == ColumnsByRoot;
                    mux.open(bulk ? Yamux::Reply::Bulk : Yamux::Reply::Control);
                } else
                    mux.open();
                rpc::multistream::select(mux, std::span(&method, 1));
                stage = "request write";
                mux.write(request);
                mux.close_write();
                stage = "response";
                read_responses(mux, method, network, genesis, [&](View packet) {
                    receive(packet);
                    ++replies;
                }, &started);
                // Status requires exactly one response. A clean FIN before
                // its first byte leaves no claim to validate. Other methods
                // can legitimately return zero chunks.
                if (!started && (method == rpc::Protocol::StatusV1 || method == rpc::Protocol::StatusV2))
                    throw MuxDisconnect("missing response: empty Status stream");
            }, active->mux);
        } catch (const Invalid &error) {
            failed = true;
            active.reset();
            auto message = std::string("libp2p ") + stage + " " + std::string(rpc::id(method)) + " " +
                           error.what() + " (accepted chunks " + std::to_string(replies) + ")";
            if (!started && dynamic_cast<const RangeConnectUnavailable *>(&error))
                throw RangeConnectUnavailable(message);
            if (!started && dynamic_cast<const RangeGreetingClosed *>(&error))
                throw RangeGreetingClosed(message);
            if (!started && dynamic_cast<const MuxDisconnect *>(&error))
                throw RangeDisconnected(message);
            if (!started && dynamic_cast<const rpc::multistream::Unsupported *>(&error))
                throw rpc::multistream::Unsupported(message);
            throw Invalid(message);
        } catch (...) {
            // Never reconnect under a successful Status from another session.
            failed = true;
            active.reset();
            throw;
        }
    }
};
// An entire batch is reserved, even if its first provider succeeds. Share
// peers that can supply a whole reconstructible set across the remaining
// rounds. The directory is already sorted by descending group count.
void share_custodians(const Spec &s, std::vector<const PeerRecord *> &data, usize rounds) {
    if (rounds <= 1 || data.size() <= 2)
        return;
    const auto per_group = s.number_of_columns / s.number_of_custody_groups;
    const auto partial = std::find_if(data.begin(), data.end(), [&](const auto *entry) {
        return *entry->enr.custody_group_count * per_group < follow_column_count;
    });
    const usize whole = partial - data.begin();
    if (whole < 2)
        return;
    // Deferred retry needs at least two data identities. With no partial
    // providers the second one must also come from the stronger pool.
    const usize keep = std::max<usize>(partial == data.end() ? 2 : 1, ceil_div(whole, rounds));
    data.erase(data.begin() + keep, partial);
}

// Keep the original order whenever the ranked prefix can reconstruct.
// Only an unusable prefix justifies computing masks for the rest of the
// signed directory. Proof services and previously reserved IDs are absent.
usize cover_columns(const Spec &s, std::vector<const PeerRecord *> &data, usize limit) {
    const auto slots = std::min(limit, data.size());
    if (!slots)
        return 0; // The caller diagnoses missing TCP peers or a proof-only batch.
    std::vector<CustodyMask> masks;
    masks.reserve(slots);
    CustodyMask covered;
    for (const auto *entry : data) {
        const auto &e = entry->enr;
        masks.push_back(custody_mask(s, e.node_id, *e.custody_group_count));
        if (masks.size() <= slots) {
            covered |= masks.back();
            if (covered.count() >= follow_column_count)
                return masks.size();
        }
    }

    ensure(slots < data.size(), "insufficient custody coverage");
    // Pick the largest contribution to the still-uncovered indices.
    // Stable rotation retains the signed directory's tie break and leaves
    // unused candidates in their original order for deferred replacement.
    covered.reset();
    for (usize i = 0; i < slots; ++i) {
        usize best = i, gain = 0;
        for (usize j = i; j < masks.size(); ++j) {
            auto extra = (masks[j] & ~covered).count();
            if (extra > gain) {
                best = j;
                gain = extra;
            }
        }
        if (!gain)
            break;
        covered |= masks[best];
        std::rotate(data.begin() + i, data.begin() + best, data.begin() + best + 1);
        std::rotate(masks.begin() + i, masks.begin() + best, masks.begin() + best + 1);
        if (covered.count() >= follow_column_count)
            return i + 1;
    }
    throw Invalid("insufficient custody coverage within peer limit");
}
} // namespace

void Targets::validate() const {
    ensure(automatic() || ids.empty() == cache.empty(), "use --peer-cache and --peer-id together");
    ensure(records.empty() || cache.empty(), "choose --peer-enr or --peer-cache");
    ensure(!loopback || enabled(), "--allow-loopback requires a libp2p peer");
    ensure(records.size() + ids.size() <= 1 + RangeSyncOptions::max_sync_peers,
           "too many libp2p peers");
}

std::vector<Enr> Targets::resolve(const Spec &s, u64 epoch, const Root &genesis,
                                  Selection policy, usize proof_peers,
                                  const std::set<Root> &excluded, usize limit, usize custody_rounds) const {
    validate();
    ensure(proof_peers && proof_peers <= RangeSyncOptions::max_sync_peers,
           "invalid proof peer count");
    ensure(limit && limit <= 1 + RangeSyncOptions::max_deferred_peers &&
               (policy != Selection::ProofThenCustody || proof_peers < limit),
           "invalid cached peer limit");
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
    if (!cache.empty()) {
        PeerDirectory dir(PeerDirectory::max_capacity);
        peer_cache::Cache snapshot;
        snapshot.open_directory(cache, dir, true);
        auto candidates = dir.select(PeerRole::Consensus, s, epoch, genesis);
        if (automatic()) {
            auto available = [&](const Enr &enr) {
                return !excluded.contains(enr.node_id) && !used.contains(enr.node_id) &&
                       !Endpoint::problem(enr, loopback);
            };
            if (policy != Selection::Consensus) {
                usize eligible = 0;
                if (custody_rounds > 1)
                    for (const auto *entry : candidates)
                        eligible += available(entry->enr);
                if (policy == Selection::ProofThenCustody) {
                    // Preserve the single-service policy. With an explicit
                    // pool, leave the largest custody advertisements for data.
                    if (proof_peers > 1)
                        std::stable_sort(candidates.begin(), candidates.end(), [](auto *a, auto *b) {
                            return a->enr.custody_group_count < b->enr.custody_group_count;
                        });
                    for (const auto *entry : candidates)
                        if (available(entry->enr)) {
                            add(entry->enr);
                            if (result.size() == proof_peers)
                                break;
                        }
                    ensure(result.size() == proof_peers, "insufficient cached proof peers");
                }
                // Filter the entire directory before applying the connection
                // limit. Keep directory order among equal custody counts.
                candidates = dir.select(PeerRole::Custody, s, epoch, genesis);
                std::erase_if(candidates, [&](const auto *entry) { return !available(entry->enr); });
                std::stable_sort(candidates.begin(), candidates.end(), [](auto *a, auto *b) {
                    return a->enr.custody_group_count > b->enr.custody_group_count;
                });
                const usize proofs = result.size(), custodians = candidates.size();
                share_custodians(s, candidates, custody_rounds);
                const auto needed = cover_columns(s, candidates, limit - proofs);
                // Reserving a standby consumes its identity even without a
                // dial. Budget both proof and custody services across rounds,
                // but never truncate the reconstructible prefix or leave a
                // round without the two data peers needed for deferred retry.
                if (custody_rounds > 1 && eligible / custody_rounds >= proofs + 2) {
                    const auto share = std::min(ceil_div(eligible, custody_rounds) - proofs,
                                                ceil_div(custodians, custody_rounds));
                    limit = std::min(limit, proofs + std::max<usize>({2, needed, share}));
                }
            }
            // The directory also admits QUIC-only records. Apply the TCP
            // policy before counting peers against the requester's limit.
            for (const auto *entry : candidates) {
                if (!available(entry->enr))
                    continue;
                add(entry->enr);
                if (result.size() == limit)
                    break;
            }
            ensure(!result.empty(), "no eligible cached TCP peers");
            return result;
        }
        std::map<std::string, const Enr *> selected;
        for (const auto *entry : candidates) {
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

RangeExchange requester(const Enr &peer, bool loopback, u64 timeout_ms, const Spec &network,
                        const Root &genesis, u64 now, std::function<u64()> slot_clock,
                        InboundFactory mesh, u64 dial_timeout_ms) {
    auto session = std::make_shared<Session>(peer, loopback, timeout_ms, network, genesis, now);
    ensure(dial_timeout_ms <= timeout_ms, "dial timeout exceeds stream timeout");
    session->dial_timeout = dial_timeout_ms;
    session->slot_clock = std::move(slot_clock);
    session->mesh = std::move(mesh);
    return [session](rpc::Protocol method, View request, const std::function<void(View)> &receive) {
        session->exchange(method, request, receive);
    };
}

struct MeshConnection::Impl {
    MeshStream stream;
    bool claimed = false;
    usize frames = 0;
    Clock::time_point deadline;
    Session session;

    Impl(const Enr &peer, bool loopback, u64 timeout_ms, const Spec &s, const Root &genesis, u64 slot,
         MeshStream handler)
        : stream(std::move(handler)), session(peer, loopback, timeout_ms, s, genesis, slot) {
        deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    }
};

MeshConnection::~MeshConnection() = default;

MeshConnection::MeshConnection(const Enr &peer, bool loopback, u64 timeout_ms, const Spec &s,
                               const Root &genesis, u64 slot, wire::Status local, MeshStream handler,
                               std::function<u64()> slot_clock)
    : impl_(std::make_unique<Impl>(peer, loopback, timeout_ms, s, genesis, slot, std::move(handler))) {
    auto &session = impl_->session;
    const auto &stream = impl_->stream;
    ensure(stream.receive && stream.next_write && stream.complete, "missing mesh stream handler");
    session.slot_clock = std::move(slot_clock);
    session.mesh = [this]() -> InboundStream {
        if (impl_->claimed)
            throw std::runtime_error("duplicate inbound mesh stream");
        impl_->claimed = true;
        return [this](View bytes, bool eof) -> InboundReply {
            try {
                impl_->stream.receive(bytes, eof);
            } catch (const Invalid &error) {
                // The normal control handler resets malformed requests. A bad
                // publication must instead abort the entire subscription.
                throw std::runtime_error(std::string("mesh receive: ") + error.what());
            }
            return {{}, eof};
        };
    };
    handshake([&](rpc::Protocol method, View request, const auto &receive) {
        session.exchange(method, request, receive);
    }, s, genesis, slot, local, session.slot_clock);
    session.active->tcp.set_deadline(impl_->deadline);
    std::visit([](auto &mux) {
        mux.open();
        negotiate(mux, {gossipsub::protocol});
    }, session.active->mux);
}

void MeshConnection::poll() try {
    auto &session = impl_->session;
    ensure(!session.failed, "mesh connection already failed");
    const auto &stream = impl_->stream;
    std::visit([&](auto &mux) {
        // Never write recursively from an inbound handler. The same deadline
        // covers Status, negotiation, all events and both streams.
        while (!stream.complete()) {
            ensure(++impl_->frames <= 16384 && Clock::now() < impl_->deadline,
                   "mesh receive limit exceeded");
            auto outgoing = stream.next_write();
            if (!outgoing.empty())
                mux.write(outgoing);
            mux.pump_inbound();
        }
    }, session.active->mux);
    ensure(Clock::now() < impl_->deadline, "mesh receive timed out");
} catch (...) {
    impl_->session.failed = true;
    impl_->session.active.reset();
    throw;
}

} // namespace cl::p2p
