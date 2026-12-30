// SPDX-License-Identifier: GPL-3.0-only
// consensus-specs/phase0/p2p-interface.md, "The gossip domain" and
// "Gossipsub size limits". This is the subscriptions/publish subset of RPC.
#include "cl/gossipsub.hpp"
#include "cl/io.hpp"

namespace cl::p2p::gossipsub {
namespace {
usize compressed_limit(const Spec &s) {
    return 32 + s.max_payload_size + s.max_payload_size / 6;
}
usize width(usize n) {
    usize bytes = 1;
    while (n >= 128) {
        n >>= 7;
        ++bytes;
    }
    return bytes;
}
// All accepted protobuf tags occupy a single byte.
usize field_size(usize n) {
    return 1 + width(n) + n;
}
void put(Buffer &out, usize n) {
    while (n >= 128) {
        out.push_back(u8(n | 128));
        n >>= 7;
    }
    out.push_back(u8(n));
}
void header(Buffer &out, u8 tag, usize size) {
    out.push_back(tag);
    put(out, size);
}
u8 byte(View &input) {
    ensure(!input.empty(), "truncated GossipSub protobuf");
    const u8 b = input.front();
    input = input.subspan(1);
    return b;
}
usize length(View &input) {
    u32 n = 0;
    for (unsigned shift = 0; shift <= 28; shift += 7) {
        const auto b = byte(input);
        ensure(shift < 28 || b < 16, "GossipSub length overflow");
        n |= u32(b & 127) << shift;
        if (b < 128) {
            ensure(!shift || b, "noncanonical GossipSub length");
            return n;
        }
    }
    throw Invalid("overlong GossipSub length");
}
View field(View &input) {
    const auto n = length(input);
    ensure(n <= input.size(), "truncated GossipSub field");
    const auto out = input.first(n);
    input = input.subspan(n);
    return out;
}
wire::Topic topic(View &input, const Spec &network, const Root &genesis, u64 epoch) {
    const auto raw = field(input);
    ensure(!raw.empty(), "empty GossipSub topic");
    auto result = wire::Topic::parse({reinterpret_cast<const char *>(raw.data()), raw.size()});
    result.validate(network, epoch, genesis);
    return result;
}
void check_payload(const Spec &network, wire::Kind kind, View data, usize &remaining) {
    ensure(!data.empty() && data.size() <= compressed_limit(network), "invalid GossipSub data size");
    // As in wire::receive, require raw Snappy and a valid instance of the
    // topic's SSZ type. Also bound total expansion across the entire RPC.
    auto plain = unsnappy(data, remaining);
    remaining -= plain.size();
    (void)wire::decode_gossip(network, kind, plain);
}
Subscription subscription(View input, const Spec &network, const Root &genesis, u64 epoch) {
    std::optional<bool> subscribe;
    std::optional<wire::Topic> name;
    while (!input.empty()) {
        const auto tag = byte(input);
        if (tag == 0x08 && !subscribe) {
            const auto value = byte(input);
            ensure(value <= 1, "invalid GossipSub subscription flag");
            subscribe = value != 0;
        } else if (tag == 0x12 && !name)
            name = topic(input, network, genesis, epoch);
        else
            throw Invalid("unexpected GossipSub subscription field");
    }
    ensure(subscribe && name, "incomplete GossipSub subscription");
    return {*subscribe, *name};
}
Message publication(View input, const Spec &network, const Root &genesis, u64 epoch, usize &remaining) {
    std::optional<View> data;
    std::optional<wire::Topic> name;
    while (!input.empty()) {
        const auto tag = byte(input);
        if (tag == 0x12 && !data)
            data = field(input);
        else if (tag == 0x22 && !name)
            name = topic(input, network, genesis, epoch);
        else
            // StrictNoSign. Even zero-length from, seqno, signature and key
            // fields are forbidden. Also reject duplicates and wrong types.
            throw Invalid("unexpected GossipSub publication field");
    }
    ensure(data && name, "incomplete GossipSub publication");
    check_payload(network, name->kind, *data, remaining);
    return {*name, Buffer(data->begin(), data->end())};
}
} // namespace

Codec::Codec(const Spec &s, const Root &genesis, u64 epoch)
    : network_(s.at(s.fork_at(epoch))), genesis_(genesis), epoch_(epoch) {
    ensure(s.max_payload_size && s.max_payload_size <= (64u << 20), "invalid GossipSub payload limit");
}
usize Codec::max_message_size() const {
    return std::max<usize>(1u << 20, compressed_limit(network_) + 1024);
}
Buffer Codec::encode(const Rpc &rpc) const {
    ensure(rpc.subscriptions.size() <= max_subscriptions && rpc.publish.size() <= max_publications,
           "too many GossipSub records");
    // Compute the exact framed size before allocating or copying any data.
    usize size = 0, remaining = network_.max_payload_size;
    std::vector<std::string> names;
    names.reserve(rpc.subscriptions.size() + rpc.publish.size());
    auto count = [&](const wire::Topic &name, usize other) {
        name.validate(network_, epoch_, genesis_);
        const auto &text = names.emplace_back(name.name());
        size += field_size(other + field_size(text.size()));
        ensure(size + width(size) <= max_message_size(), "oversize GossipSub RPC");
    };
    for (const auto &sub : rpc.subscriptions)
        count(sub.topic, 2);
    for (const auto &msg : rpc.publish) {
        ensure(msg.data.size() <= compressed_limit(network_), "oversize GossipSub data");
        count(msg.topic, field_size(msg.data.size()));
        check_payload(network_, msg.topic.kind, msg.data, remaining);
    }
    ensure(size, "empty GossipSub RPC");
    Buffer out;
    out.reserve(width(size) + size);
    put(out, size);
    usize i = 0;
    auto write_name = [&](u8 tag) {
        const auto &text = names[i++];
        header(out, tag, text.size());
        append(out, {reinterpret_cast<const u8 *>(text.data()), text.size()});
    };
    for (const auto &sub : rpc.subscriptions) {
        header(out, 0x0a, 2 + field_size(names[i].size()));
        out.push_back(0x08);
        out.push_back(u8(sub.subscribe));
        write_name(0x12);
    }
    for (const auto &msg : rpc.publish) {
        header(out, 0x12, field_size(msg.data.size()) + field_size(names[i].size()));
        header(out, 0x12, msg.data.size());
        append(out, msg.data);
        write_name(0x22);
    }
    return out;
}
Rpc Codec::decode(View input) const {
    ensure(input.size() <= max_message_size(), "oversize GossipSub RPC");
    View body = field(input);
    ensure(input.empty() && !body.empty(), "expected one nonempty GossipSub RPC");
    Rpc rpc;
    usize remaining = network_.max_payload_size;
    while (!body.empty()) {
        const auto tag = byte(body);
        if (tag == 0x0a) {
            ensure(rpc.subscriptions.size() < max_subscriptions, "too many GossipSub subscriptions");
            rpc.subscriptions.push_back(subscription(field(body), network_, genesis_, epoch_));
        } else if (tag == 0x12) {
            ensure(rpc.publish.size() < max_publications, "too many GossipSub publications");
            rpc.publish.push_back(publication(field(body), network_, genesis_, epoch_, remaining));
        } else
            throw Invalid("unsupported GossipSub RPC field");
    }
    return rpc;
}

std::optional<Rpc> Codec::next(View &input) try {
    ensure(!closed_, "closed GossipSub stream");
    while (!expected_ && !input.empty()) {
        const auto b = byte(input);
        pending_.push_back(b);
        ensure(pending_.size() < 5 || b < 16, "GossipSub length overflow");
        if (b < 128) {
            View prefix = pending_;
            const auto n = length(prefix);
            ensure(n && n <= max_message_size() - pending_.size(), "invalid GossipSub frame size");
            expected_ = pending_.size() + n;
        }
    }
    if (!expected_)
        return {};
    const auto n = std::min(input.size(), expected_ - pending_.size());
    // A bare length prefix does not allocate the claimed body.
    if (pending_.size() + n > pending_.capacity())
        pending_.reserve(std::min(expected_, std::max(pending_.size() + n, 2 * pending_.capacity())));
    append(pending_, input.first(n));
    input = input.subspan(n);
    if (pending_.size() < expected_)
        return {};
    auto result = decode(pending_);
    pending_.clear();
    expected_ = 0;
    return result;
} catch (...) {
    closed_ = true;
    throw;
}
void Codec::finish() {
    ensure(!closed_, "closed GossipSub stream");
    closed_ = true;
    ensure(pending_.empty(), "truncated GossipSub stream");
}
} // namespace cl::p2p::gossipsub
