// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "topics.hpp"

namespace cl::p2p::gossipsub {
inline constexpr std::string_view protocol = "/meshsub/1.1.0";

struct Subscription {
    bool subscribe = false;
    wire::Topic topic{};
    bool operator==(const Subscription &) const = default;
};
struct Message {
    wire::Topic topic{};
    Buffer data; // Original raw Snappy block for Gossip::receive or wire::gossip_id.
    bool operator==(const Message &) const = default;
};
struct Rpc {
    std::vector<Subscription> subscriptions;
    std::vector<Message> publish;
    bool operator==(const Rpc &) const = default;
};

// One subscription epoch per decoder. Only subscription and anonymous publish
// records are supported. Reject the whole RPC on mesh control or unknown fields.
// A valid SSZ shape is not a consensus verdict. A caller must still check each
// message (including signatures, subnets and timing) before acting on it.
class Codec {
    Spec network_;
    Root genesis_;
    u64 epoch_;
    Buffer pending_;
    usize expected_ = 0;
    bool closed_ = false;

  public:
    // Prysm's pubsub_filter.go caps subscriptions at 500. The publication
    // count and aggregate decompression budget are additional local bounds.
    static constexpr usize max_subscriptions = 500, max_publications = 1024;
    Codec(const Spec &, const Root &genesis, u64 epoch);
    usize max_message_size() const;
    // These take or return exactly one length-prefixed protobuf RPC.
    Buffer encode(const Rpc &) const;
    Rpc decode(View) const;

    // Consume up to one frame, leaving subsequent bytes in input. A partial
    // frame returns nullopt. Discard the decoder after an error or finish().
    std::optional<Rpc> next(View &input);
    void finish();
};
} // namespace cl::p2p::gossipsub
