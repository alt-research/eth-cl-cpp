// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p_control.hpp"
#include "cl/light.hpp"
#include "cl/multistream.hpp"
#include <memory>

namespace cl::p2p {
void check_status_head(const Spec &s, const Root &genesis, u64 now, const wire::Status &local,
                       const wire::Status &remote) {
    ensure(s.slots_per_epoch, "invalid epoch length");
    std::optional<Root> known;
    if (!remote.finalized_epoch)
        known = Root{};
    else if (remote.finalized_epoch == local.finalized_epoch)
        known = local.finalized_root;
    rpc::check_peer(s, genesis, now / s.slots_per_epoch, remote, known);
    ensure(remote.head_slot <= now && remote.head_root != Root{} &&
               remote.finalized_epoch <= remote.head_slot / s.slots_per_epoch,
           "invalid peer Status head");
}

namespace {
using namespace rpc::multistream;
using enum rpc::Protocol;
constexpr std::string_view identify = "/ipfs/id/1.0.0", echo = "/ipfs/ping/1.0.0";

// identify.proto has length-delimited PublicKey, protocols and agentVersion.
// This outbound connection has no listening addresses or signed peer record.
void varint(Buffer &out, usize value) {
    while (value >= 128) {
        out.push_back(u8(value | 128));
        value >>= 7;
    }
    out.push_back(u8(value));
}
void field(Buffer &out, u8 number, View value) {
    out.push_back(u8((number << 3) | 2));
    varint(out, value.size());
    append(out, value);
}
void field(Buffer &out, u8 number, std::string_view text) {
    field(out, number, View(reinterpret_cast<const u8 *>(text.data()), text.size()));
}

struct Profile {
    Spec network;
    Root genesis;
    u64 now;
    std::function<u64()> slot_clock;
    wire::Status local;
    std::vector<std::string_view> protocols;
    Buffer message;

    Profile(const Spec &s, const Root &root, u64 slot, rpc::Protocol method, View request,
            View identity, const std::function<u64()> &clock)
        : network(s), genesis(root), now(slot), slot_clock(clock) {
        ensure(identity.size() == 37 && std::ranges::equal(identity.first(4), Bytes<4>{8, 2, 18, 33})
                   && (identity[4] == 2 || identity[4] == 3),
               "invalid local Identify key");
        ensure(method == (s.has(Fork::Fulu) ? StatusV2 : StatusV1), "wrong local Status protocol");
        local = std::get<wire::Status>(rpc::Request::read(s, method, request).params);
        check_status_head(s, root, slot, local, local);
        protocols = {identify, echo, rpc::id(method), rpc::id(Ping), rpc::id(Goodbye), rpc::id(MetadataV1)};
        if (s.has(Fork::Altair))
            protocols.push_back(rpc::id(MetadataV2));
        if (s.has(Fork::Fulu))
            protocols.push_back(rpc::id(MetadataV3));
        if (s.has(Fork::Izar))
            protocols.push_back(rpc::id(MetadataV4));
        Buffer record;
        field(record, 1, identity);
        for (auto protocol : protocols)
            field(record, 3, protocol);
        field(record, 6, "eth-cl-cpp/1");
        varint(message, record.size());
        append(message, record);
    }

    Buffer answer(std::string_view name, View input, std::string &disconnect) const {
        const auto method = rpc::protocol(name);
        auto request = rpc::Request::read(network, method, input);
        rpc::Response response(network, genesis, request);
        Buffer out;
        if (method == StatusV1 || method == StatusV2) {
            auto received = slot_clock ? slot_clock() : now;
            ensure(received >= now && network.fork_at(received / network.slots_per_epoch) == network.fork &&
                       fork_digest(network, received / network.slots_per_epoch, genesis) == local.fork_digest,
                   "invalid crossed Status clock");
            check_status_head(network, genesis, received, local, std::get<wire::Status>(request.params));
            out = response.write(local);
        } else if (method == Goodbye) {
            out = response.write(u64(0));
            disconnect = "peer Goodbye (reason " + std::to_string(std::get<u64>(request.params)) + ")";
        } else {
            // No persistent custody or changing subscriptions. Never claim
            // custody of columns merely requested during a range download.
            wire::Metadata meta{};
            if (method == MetadataV4)
                meta.attnets[0] = 1; // Izar's fixed attnets representation.
            out = method == Ping ? response.write(meta.seq_number) : response.write(meta);
        }
        response.finish();
        return out;
    }
};

// Return a token only once both the canonical length and the complete
// delimiter-terminated text have arrived. Leave any pipelined payload alone.
std::optional<std::string_view> token(View &input) {
    if (input.empty())
        return {};
    usize prefix = 1, length = input[0] & 127;
    if (input[0] & 128) {
        if (input.size() == 1)
            return {};
        ensure(input[1] && input[1] <= 8, "invalid multistream varint");
        length |= usize(input[1]) << 7;
        prefix = 2;
    }
    ensure(length > 1 && length <= token_limit, "invalid multistream token size");
    if (length > input.size() - prefix)
        return {};
    std::string_view text(reinterpret_cast<const char *>(input.data() + prefix), length);
    ensure(text.find('\n') == length - 1, "invalid multistream delimiter");
    input = input.subspan(prefix + length);
    return text.substr(0, length - 1);
}

struct Handler {
    std::shared_ptr<const Profile> peer;
    Buffer pending;
    std::string_view selected;
    usize offers = 0;
    bool greeted = false;

    explicit Handler(std::shared_ptr<const Profile> p) : peer(std::move(p)) {}

    InboundReply operator()(View input, bool eof) try {
        ensure(input.size() <= 8192, "oversize control fragment");
        append(pending, input);
        View bytes = pending;
        InboundReply out;
        while (selected.empty()) {
            auto next = token(bytes);
            if (!next)
                break;
            if (!greeted) {
                ensure(*next == version, "unsupported multistream version");
                append_token(out.data, version);
                greeted = true;
                continue;
            }
            ensure(++offers <= offer_limit, "too many multistream offers");
            auto found = std::ranges::find(peer->protocols, *next);
            if (found == peer->protocols.end()) {
                append_token(out.data, "na");
                continue;
            }
            selected = *found;
            append_token(out.data, selected);
        }
        if (selected.empty()) {
            ensure(!eof, "truncated multistream negotiation");
        } else if (selected == identify) {
            ensure(bytes.empty(), "unexpected Identify data");
            append(out.data, peer->message);
            out.finish = true;
        } else if (selected == echo) {
            // A libp2p peer may issue several challenges before closing.
            auto complete = bytes.size() / 32 * 32;
            append(out.data, bytes.first(complete));
            bytes = bytes.subspan(complete);
            ensure(!eof || bytes.empty(), "truncated ping");
            out.finish = eof;
        } else {
            // Every supported Ethereum request is at most a 92-byte Status
            // plus the length prefix and Snappy framing. Require half-close.
            ensure(bytes.size() <= 256, "oversize control request");
            if (eof) {
                append(out.data, peer->answer(selected, bytes, out.disconnect));
                out.finish = true;
            }
        }
        if (!out.finish)
            pending.erase(pending.begin(), pending.end() - bytes.size());
        return out;
    } catch (const Invalid &) {
        return {{}, false, true};
    }
};
} // namespace

InboundFactory control_streams(const Spec &s, const Root &genesis, u64 now, rpc::Protocol method,
                               View request, View identity, const std::function<u64()> &slot_clock) {
    auto view = std::make_shared<const Profile>(s, genesis, now, method, request, identity, slot_clock);
    return [view] { return Handler(view); };
}
} // namespace cl::p2p
