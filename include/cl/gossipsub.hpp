// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "topics.hpp"
#include <deque>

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
using MessageId = Bytes<20>;
struct IHave {
    wire::Topic topic{};
    std::vector<MessageId> ids;
    bool operator==(const IHave &) const = default;
};
struct IWant {
    std::vector<MessageId> ids;
    bool operator==(const IWant &) const = default;
};
struct Prune {
    wire::Topic topic{};
    // Wire value in seconds. Consumers must bound it before scheduling.
    std::optional<u64> backoff{};
    bool operator==(const Prune &) const = default;
};
struct Control {
    std::vector<IHave> ihave;
    std::vector<IWant> iwant;
    std::vector<wire::Topic> graft;
    std::vector<Prune> prune;
    bool operator==(const Control &) const = default;
};
struct Rpc {
    std::vector<Subscription> subscriptions;
    std::vector<Message> publish;
    std::optional<Control> control{};
    bool operator==(const Rpc &) const = default;
};

// One subscription epoch per decoder. Mesh control is data only. This codec
// rejects PRUNE peer exchange (PX) and unknown fields and never dials a peer.
// A valid SSZ shape is not a consensus verdict. A caller must still check each
// message (including signatures, subnets and timing) before acting on it.
class Codec {
    Spec network_;
    Root genesis_;
    u64 epoch_;
    Buffer pending_;
    usize expected_ = 0;
    bool closed_ = false;
    friend class SubscriptionStream;
    friend class RemoteSubscriptions;
    // Only the scheduled receiver can defer SSZ decoding to Gossip::receive.
    Rpc decode(View, const wire::Topic *, bool subscriptions_only = false) const;
    std::optional<Rpc> next(View &, const wire::Topic *, bool subscriptions_only = false);

  public:
    // Prysm's pubsub_filter.go caps subscriptions at 500. The publication
    // count and aggregate decompression budget are additional local bounds.
    static constexpr usize max_subscriptions = 500, max_publications = 1024;
    // Shared by all control kinds within a single RPC. Duplicate records
    // and IDs count towards the limits, regardless of their order.
    static constexpr usize max_controls = 500, max_ids = 5000;
    Codec(const Spec &, const Root &genesis, u64 epoch);
    usize max_message_size() const;
    // These take or return exactly one length-prefixed protobuf RPC.
    Buffer encode(const Rpc &) const;
    Rpc decode(View) const;

    // Require one publication and no other records. Check only framing,
    // topic and compressed size. The result borrows the frame's bytes and
    // must go through Gossip::receive before use as a consensus message.
    [[nodiscard]] View single_publication(View frame, const wire::Topic &expected) const;

    // Consume up to one frame, leaving subsequent bytes in input. A partial
    // frame returns nullopt. Discard the decoder after an error or finish().
    std::optional<Rpc> next(View &input);
    void finish();
};

// During range sync the local subscription set is empty. Observe the
// remote's topic changes without requesting publications or joining a mesh.
class RemoteSubscriptions {
    Codec codec_;
    std::vector<wire::Topic> active_;
    usize frames_ = 0, remaining_ = 64 << 10;
    bool closed_ = false;

  public:
    RemoteSubscriptions(const Spec &s, const Root &root, u64 epoch) : codec_(s, root, epoch) {}
    void receive(View input, bool eof);
    usize frames() const { return frames_; }
    usize size() const { return active_.size(); }
};

// A bounded receive-only subscription on one authenticated connection.
// A successful exchange supplies untrusted raw Snappy to Gossip::receive.
// It neither validates consensus nor forwards traffic to another peer.
class SubscriptionStream {
    struct Interest {
        wire::Topic topic;
        bool remote = false, grafted = false;
    };
    Codec codec_;
    std::vector<Interest> interests_;
    std::vector<usize> schedule_;
    bool sent_ = false, partial_ = false;
    bool failed_ = false;
    usize frames_ = 0, received_ = 0;
    struct Publication {
        Buffer data;
        u64 receipt_ms;
    };
    std::deque<Publication> publications_;

  public:
    static constexpr usize max_blocks = 32;
    SubscriptionStream(const Spec &, const Root &genesis, u64 epoch, wire::Topic, usize count = 1);
    // One publication per entry, at most three different topics, in first-use order.
    SubscriptionStream(const Spec &, const Root &genesis, u64 epoch, std::span<const wire::Topic>);
    // Poll after negotiation and between complete mux frames. An empty
    // result means there is no control traffic to write yet.
    Buffer next_write();
    // Stamp each RPC when the last fragment arrives. Coalesced messages
    // share a receipt time even if the caller drains them much later.
    void receive(View, bool eof, u64 receipt_ms = 0);
    // A mux frame can end several RPCs. Keep them in order and count each
    // against the original schedule, including those already consumed.
    usize pending() const { return publications_.size(); }
    bool complete() const { return pending() != 0; }
    u64 receipt_ms() const;
    Buffer take();
};
} // namespace cl::p2p::gossipsub
