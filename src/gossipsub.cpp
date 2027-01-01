// SPDX-License-Identifier: GPL-3.0-only
// consensus-specs/phase0/p2p-interface.md, "The gossip domain" and
// "Gossipsub size limits". Mesh control uses the v1.1 fields in
// go-libp2p-pubsub v0.20.0 pb/rpc.proto.
#include "cl/gossipsub.hpp"
#include "cl/io.hpp"

namespace cl::p2p::gossipsub {
namespace {
usize compressed_limit(const Spec &s) {
    return 32 + s.max_payload_size + s.max_payload_size / 6;
}
usize width(u64 n) {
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
void put(Buffer &out, u64 n) {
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
View frame_body(View input, usize limit) {
    ensure(input.size() <= limit, "oversize GossipSub RPC");
    View body = field(input);
    ensure(input.empty() && !body.empty(), "expected one nonempty GossipSub RPC");
    return body;
}
wire::Topic topic(View &input, const Spec &network, const Root &genesis, u64 epoch) {
    const auto raw = field(input);
    ensure(!raw.empty(), "empty GossipSub topic");
    auto result = wire::Topic::parse({reinterpret_cast<const char *>(raw.data()), raw.size()});
    result.validate(network, epoch, genesis);
    return result;
}
void check_size(const Spec &network, View data) {
    ensure(!data.empty() && data.size() <= compressed_limit(network), "invalid GossipSub data size");
}
void check_payload(const Spec &network, wire::Kind kind, View data, usize &remaining) {
    check_size(network, data);
    // As in wire::receive, require raw Snappy and a valid instance of the
    // topic's SSZ type. Also bound total expansion across the entire RPC.
    auto plain = unsnappy(data, remaining);
    remaining -= plain.size();
    (void)wire::decode_gossip(network, kind, plain);
}
Subscription subscription(View input, const Spec &network, const Root &genesis, u64 epoch) {
    std::optional<bool> subscribe;
    std::optional<wire::Topic> name;
    bool requests_partial = false, supports_partial = false;
    while (!input.empty()) {
        const auto tag = byte(input);
        if (tag == 0x08 && !subscribe) {
            const auto value = byte(input);
            ensure(value <= 1, "invalid GossipSub subscription flag");
            subscribe = value != 0;
        } else if (tag == 0x12 && !name)
            name = topic(input, network, genesis, epoch);
        else if (tag == 0x18 || tag == 0x20) {
            // Go emits these proto2 extension flags even when disabled.
            // A v1.1 subscriber consumes only complete publications.
            bool &seen = tag == 0x18 ? requests_partial : supports_partial;
            ensure(!seen && byte(input) == 0, "unsupported GossipSub partial subscription");
            seen = true;
        } else
            throw Invalid("unexpected GossipSub subscription field");
    }
    ensure(subscribe && name, "incomplete GossipSub subscription");
    return {*subscribe, *name};
}
std::pair<wire::Topic, View> publication(View input, const Spec &network, const Root &genesis, u64 epoch) {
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
    return {*name, *data};
}

// ControlMessage fields 1..4 contain nested protobufs. Ethereum message
// IDs contain 20 opaque bytes and can include arbitrary byte sequences.
constexpr u8 ihave = 0x0a, iwant = 0x12, graft = 0x1a, prune = 0x22;

u64 seconds(View &input) {
    u64 n = 0;
    for (unsigned shift = 0; shift <= 63; shift += 7) {
        const auto b = byte(input);
        ensure(shift < 63 || b <= 1, "GossipSub backoff overflow");
        n |= u64(b & 127) << shift;
        if (b < 128) {
            ensure(!shift || b, "noncanonical GossipSub backoff");
            return n;
        }
    }
    throw Invalid("overlong GossipSub backoff");
}

Control read_control(View input, const Spec &network, const Root &genesis, u64 epoch) {
    ensure(!input.empty(), "empty GossipSub control");
    Control out;
    usize records = 0, count = 0;
    while (!input.empty()) {
        ensure(++records <= Codec::max_controls, "too many GossipSub control records");
        const auto kind = byte(input);
        ensure(kind == ihave || kind == iwant || kind == graft || kind == prune,
               "unsupported GossipSub control");
        auto item = field(input);
        std::optional<wire::Topic> name;
        std::optional<u64> backoff;
        std::vector<MessageId> ids;
        while (!item.empty()) {
            const auto tag = byte(item);
            if (kind != iwant && tag == 0x0a && !name)
                name = topic(item, network, genesis, epoch);
            else if ((kind == ihave && tag == 0x12) || (kind == iwant && tag == 0x0a)) {
                ensure(++count <= Codec::max_ids, "too many GossipSub message IDs");
                const auto id = field(item);
                ensure(id.size() == MessageId{}.size(), "invalid GossipSub message ID size");
                std::copy(id.begin(), id.end(), ids.emplace_back().begin());
            } else if (kind == prune && tag == 0x18 && !backoff)
                backoff = seconds(item);
            else if (kind == prune && tag == 0x12)
                throw Invalid("unsupported GossipSub PRUNE peer exchange");
            else
                throw Invalid("unexpected GossipSub control field");
        }
        ensure(kind == iwant || name, "missing GossipSub control topic");
        ensure((kind != ihave && kind != iwant) || !ids.empty(), "missing GossipSub message IDs");
        if (kind == ihave)
            out.ihave.push_back({*name, std::move(ids)});
        else if (kind == iwant)
            out.iwant.push_back({std::move(ids)});
        else if (kind == graft)
            out.graft.push_back(*name);
        else
            out.prune.push_back({*name, backoff});
    }
    return out;
}

Buffer write_control(const Control &control, const Spec &network, const Root &genesis, u64 epoch) {
    Buffer out;
    usize records = 0, remaining = Codec::max_ids;
    auto write = [&](u8 kind, const wire::Topic *topic, std::span<const MessageId> ids,
                     std::optional<u64> backoff = {}) {
        ensure(++records <= Codec::max_controls, "too many GossipSub control records");
        ensure((kind != ihave && kind != iwant) || !ids.empty(), "missing GossipSub message IDs");
        ensure(ids.size() <= remaining, "too many GossipSub message IDs");
        remaining -= ids.size();
        usize size = ids.size() * field_size(MessageId{}.size());
        std::string name;
        if (topic) {
            topic->validate(network, epoch, genesis);
            name = topic->name();
            size += field_size(name.size());
        }
        if (backoff)
            size += 1 + width(*backoff);
        header(out, kind, size);
        if (topic) {
            header(out, 0x0a, name.size());
            append(out, {reinterpret_cast<const u8 *>(name.data()), name.size()});
        }
        for (const auto &id : ids) {
            header(out, kind == ihave ? 0x12 : 0x0a, id.size());
            append(out, id);
        }
        if (backoff) {
            out.push_back(0x18);
            put(out, *backoff);
        }
    };
    for (const auto &notice : control.ihave)
        write(ihave, &notice.topic, notice.ids);
    for (const auto &request : control.iwant)
        write(iwant, nullptr, request.ids);
    for (const auto &name : control.graft)
        write(graft, &name, {});
    for (const auto &drop : control.prune)
        write(prune, &drop.topic, {}, drop.backoff);
    ensure(records, "empty GossipSub control");
    return out;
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
    // Control scratch is bounded by max_controls and max_ids. Compute the
    // exact framed size before allocating the frame or copying publications.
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
    Buffer control;
    if (rpc.control) {
        control = write_control(*rpc.control, network_, genesis_, epoch_);
        size += field_size(control.size());
        ensure(size + width(size) <= max_message_size(), "oversize GossipSub RPC");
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
    if (rpc.control) {
        header(out, 0x1a, control.size());
        append(out, control);
    }
    return out;
}
View Codec::single_publication(View frame, const wire::Topic &expected) const {
    auto body = frame_body(frame, max_message_size());
    ensure(byte(body) == 0x12, "expected one GossipSub publication");
    const auto message = field(body);
    ensure(body.empty(), "expected one GossipSub publication");
    const auto [name, data] = publication(message, network_, genesis_, epoch_);
    ensure(name == expected, "GossipSub topic mismatch");
    check_size(network_, data);
    return data;
}
Rpc Codec::decode(View input) const {
    return decode(input, nullptr);
}
Rpc Codec::decode(View input, const wire::Topic *expected, bool subscriptions_only) const {
    auto body = frame_body(input, max_message_size());
    Rpc rpc;
    usize remaining = network_.max_payload_size;
    while (!body.empty()) {
        const auto tag = byte(body);
        // Never decompress unsolicited publications in directory mode.
        ensure(!subscriptions_only || tag == 0x0a, "expected GossipSub subscriptions only");
        if (tag == 0x0a) {
            ensure(rpc.subscriptions.size() < max_subscriptions, "too many GossipSub subscriptions");
            rpc.subscriptions.push_back(subscription(field(body), network_, genesis_, epoch_));
        } else if (tag == 0x12) {
            ensure(rpc.publish.size() < max_publications, "too many GossipSub publications");
            const auto [name, data] = publication(field(body), network_, genesis_, epoch_);
            if (expected) {
                ensure(name == *expected, "unsolicited GossipSub topic");
                ensure(rpc.publish.empty(), "multiple GossipSub publications");
                check_size(network_, data);
            } else
                check_payload(network_, name.kind, data, remaining);
            rpc.publish.push_back({name, Buffer(data.begin(), data.end())});
        } else if (tag == 0x1a && !rpc.control)
            rpc.control = read_control(field(body), network_, genesis_, epoch_);
        else
            throw Invalid("unsupported GossipSub RPC field");
    }
    return rpc;
}

std::optional<Rpc> Codec::next(View &input) {
    return next(input, nullptr);
}
std::optional<Rpc> Codec::next(View &input, const wire::Topic *expected, bool subscriptions_only) try {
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
    auto result = decode(pending_, expected, subscriptions_only);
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

void RemoteSubscriptions::receive(View input, bool eof) try {
    ensure(!closed_ && input.size() <= remaining_, "closed or oversized subscription stream");
    remaining_ -= input.size();
    while (!input.empty()) {
        auto rpc = codec_.next(input, nullptr, true);
        if (!rpc)
            break;
        ensure(++frames_ <= 64, "too many subscription frames");
        for (const auto &sub : rpc->subscriptions) {
            auto it = std::ranges::find(active_, sub.topic);
            if (!sub.subscribe && it != active_.end())
                active_.erase(it);
            else if (sub.subscribe && it == active_.end()) {
                ensure(active_.size() < Codec::max_subscriptions, "too many active subscriptions");
                active_.push_back(sub.topic);
            }
        }
    }
    if (eof) {
        codec_.finish();
        closed_ = true;
    }
} catch (...) {
    closed_ = true;
    frames_ = 0;
    active_.clear();
    throw;
}

SubscriptionStream::SubscriptionStream(const Spec &s, const Root &genesis, u64 epoch, wire::Topic topic,
                                       usize count)
    : codec_(s, genesis, epoch) {
    ensure(count && count <= max_blocks, "invalid mesh publication count");
    topic.validate(s, epoch, genesis);
    interests_.push_back({topic});
    schedule_.resize(count);
}

SubscriptionStream::SubscriptionStream(const Spec &s, const Root &genesis, u64 epoch,
                                       std::span<const wire::Topic> schedule)
    : codec_(s, genesis, epoch) {
    ensure(!schedule.empty() && schedule.size() <= max_blocks, "invalid mesh publication count");
    schedule_.reserve(schedule.size());
    for (const auto &topic : schedule) {
        auto it = std::ranges::find(interests_, topic, &Interest::topic);
        const usize index = it - interests_.begin();
        if (it == interests_.end()) {
            ensure(index < 3, "too many mesh topics");
            topic.validate(s, epoch, genesis);
            interests_.push_back({topic});
        }
        schedule_.push_back(index);
    }
}

Buffer SubscriptionStream::next_write() {
    ensure(!failed_, "failed mesh subscription");
    Rpc request;
    if (!sent_) {
        for (const auto &entry : interests_)
            request.subscriptions.push_back({true, entry.topic});
        sent_ = true;
    }
    // A peer can open its stream and advertise topics during Status. Never
    // GRAFT partway through an RPC that arrived before we joined.
    for (auto &entry : interests_) {
        if (!entry.remote || entry.grafted || partial_)
            continue;
        if (!request.control)
            request.control.emplace();
        request.control->graft.push_back(entry.topic);
        entry.grafted = true;
    }
    if (request.subscriptions.empty() && !request.control)
        return {};
    return codec_.encode(request);
}

void SubscriptionStream::receive(View bytes, bool eof, u64 receipt_ms) try {
    ensure(!failed_, "failed mesh subscription");
    while (!bytes.empty()) {
        ensure(received_ < schedule_.size(), "unexpected data after mesh publication");
        // Decode against the next scheduled topic even when multiple RPCs
        // arrive in a single read and the caller has yet to take the first.
        const auto &expected = interests_[schedule_[received_]];
        auto rpc = codec_.next(bytes, &expected.topic);
        partial_ = !rpc;
        if (!rpc)
            break;
        ensure(++frames_ <= 64, "too many mesh RPCs");
        for (const auto &sub : rpc->subscriptions) {
            auto it = std::ranges::find(interests_, sub.topic, &Interest::topic);
            if (it != interests_.end()) {
                ensure(sub.subscribe, "peer unsubscribed from mesh topic");
                it->remote = true;
            }
        }
        if (rpc->control) {
            for (const auto &prune : rpc->control->prune)
                ensure(std::ranges::find(interests_, prune.topic, &Interest::topic) == interests_.end(),
                       "peer pruned mesh topic");
            for (const auto &graft : rpc->control->graft) {
                auto it = std::ranges::find(interests_, graft, &Interest::topic);
                ensure(sent_ && it != interests_.end() && it->remote, "unsolicited mesh GRAFT");
            }
        }
        if (!rpc->publish.empty()) {
            ensure(expected.grafted, "mesh publication before GRAFT");
            publications_.push_back({std::move(rpc->publish.front().data), receipt_ms});
            ++received_;
        }
    }
    if (eof) {
        codec_.finish();
        ensure(received_ == schedule_.size(), "peer closed mesh stream before publication");
    }
} catch (...) {
    failed_ = true;
    publications_.clear();
    throw;
}

u64 SubscriptionStream::receipt_ms() const {
    ensure(complete(), "missing mesh publication");
    return publications_.front().receipt_ms;
}

Buffer SubscriptionStream::take() {
    ensure(complete(), "missing mesh publication");
    auto data = std::move(publications_.front().data);
    publications_.pop_front();
    return data;
}
} // namespace cl::p2p::gossipsub
