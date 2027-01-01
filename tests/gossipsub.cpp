// SPDX-License-Identifier: GPL-3.0-only
#include "cl/gossipsub.hpp"
#include "cl/io.hpp"
#include "cl/light.hpp"
#include "cl/wire.hpp"
#include <iostream>

using namespace cl;
namespace gs = cl::p2p::gossipsub;
namespace {
constexpr u64 epoch = 419072;
constexpr std::string_view name = "/eth2/8c9f62fe/voluntary_exit/ssz_snappy";
const Root mainnet_genesis = chunk(unhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"));
const auto exit_topic = wire::Topic::parse(name);
const auto packed = unhex("700007fe0100ba0100"); // 112 copies of 0x07, using two overlapping copies.

template <class F> void reject(F f) {
    try {
        f();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted invalid GossipSub input");
}
void text_bytes(Buffer &out, std::string_view text) {
    out.insert(out.end(), text.begin(), text.end());
}
Buffer prefix(usize n) {
    Buffer out;
    do {
        const auto digit = n % 128;
        n /= 128;
        out.push_back(u8(digit + (n ? 128 : 0)));
    } while (n);
    return out;
}
Buffer sized(View bytes) {
    auto out = prefix(bytes.size());
    append(out, bytes);
    return out;
}
Buffer record(u8 tag, View bytes) {
    Buffer out{tag};
    append(out, sized(bytes));
    return out;
}
Buffer named(u8 tag, std::string_view text) {
    Buffer bytes;
    text_bytes(bytes, text);
    return record(tag, bytes);
}
Buffer one_sub(std::string_view topic) {
    Buffer sub{8, 1};
    append(sub, named(0x12, topic));
    return sized(record(0x0a, sub));
}
Buffer one_msg(std::string_view topic, View data) {
    auto msg = record(0x12, data);
    append(msg, named(0x22, topic));
    return sized(record(0x12, msg));
}
void remote_subscriptions(const gs::Codec &codec) {
    auto make = [] { return gs::RemoteSubscriptions(Spec{}, mainnet_genesis, epoch); };
    auto topics = make();
    const auto join = one_sub(name);
    const auto part = View(join).first(1);
    topics.receive(part, false);
    ensure(!topics.frames() && !topics.size(), "published partial subscription");
    topics.receive(View(join).subspan(1), false);
    topics.receive(join, false);
    ensure(topics.frames() == 2 && topics.size() == 1, "duplicate subscription");
    topics.receive(codec.encode({{{false, exit_topic}}, {}}), true);
    ensure(topics.frames() == 3 && !topics.size(), "ignored unsubscribe");
    reject([&] { topics.receive(join, false); });
    auto truncated = make();
    truncated.receive(join, false);
    reject([&] { truncated.receive(part, true); });
    ensure(!truncated.frames() && !truncated.size(), "retained malformed subscription stream");
    auto full = make();
    for (usize i = 0; i < 64; ++i)
        full.receive(join, false);
    reject([&] { full.receive(join, false); });
    reject([&] { make().receive(Buffer((64 << 10) + 1), false); });
    reject([&] { make().receive(one_msg(name, packed), true); });
    reject([&] { make().receive(one_sub("/eth2/00000000/voluntary_exit/ssz_snappy"), true); });
}
void subscription_stream(const gs::Codec &codec) {
    auto make = [](usize count = 1) {
        const Spec fulu(false, Fork::Fulu);
        return gs::SubscriptionStream(fulu, mainnet_genesis, epoch, exit_topic, count);
    };
    const auto join = one_sub(name);
    const auto publish = one_msg(name, packed);
    const auto part = View(join).first(1);
    auto subscribe = [&](auto &stream) {
        ensure(stream.next_write() == join && stream.next_write().empty(), "subscription repeated");
        stream.receive(part, false);
        ensure(stream.next_write().empty(), "GRAFT on partial subscription");
        stream.receive(View(join).subspan(1), false);
        auto request = codec.decode(stream.next_write());
        gs::Rpc expected;
        expected.control.emplace().graft.push_back(exit_topic);
        ensure(request == expected && stream.next_write().empty(), "incorrect mesh GRAFT");
    };
    for (usize n = 0; n < publish.size(); ++n) {
        auto stream = make();
        subscribe(stream);
        stream.receive(View(publish).first(n), false);
        ensure(!stream.complete(), "partial mesh message");
        stream.receive(View(publish).subspan(n), true);
        ensure(stream.complete() && std::move(stream).take() == packed, "changed mesh message");
    }
    // Coalescing, an exact frame boundary and a partial next length must
    // all preserve the same publication order without negotiating again.
    reject([&] { (void)make(0); });
    reject([&] { (void)make(gs::SubscriptionStream::max_blocks + 1); });
    Buffer literal{112, 0xf0, 111};
    literal.insert(literal.end(), 112, 8);
    auto pair = publish;
    append(pair, one_msg(name, literal));
    for (usize n = 0; n <= pair.size(); ++n) {
        auto stream = make(2);
        subscribe(stream);
        stream.receive(View(pair).first(n), false);
        ensure(stream.complete() == (n >= publish.size()), "incorrect first publication boundary");
        const bool first = stream.complete();
        if (first)
            ensure(stream.take() == packed, "wrong first publication");
        ensure(stream.next_write().empty(), "rejoined mesh between publications");
        stream.receive(View(pair).subspan(n), true);
        if (!first)
            ensure(stream.take() == packed, "wrong coalesced publication");
        ensure(stream.pending() == 1 && stream.take() == literal && !stream.complete(),
               "wrong second publication");
        reject([&] { (void)stream.take(); });
    }
    auto short_stream = make(2);
    subscribe(short_stream);
    reject([&] { short_stream.receive(publish, true); });
    ensure(!short_stream.complete(), "exposed publication after early EOF");
    auto overrun = make(2);
    subscribe(overrun);
    overrun.receive(publish, false);
    (void)overrun.take();
    reject([&] { overrun.receive(pair, true); });
    ensure(!overrun.complete(), "exposed publication after extra bytes");
    auto continued = make(2);
    subscribe(continued);
    continued.receive(publish, false);
    (void)continued.take();
    for (usize i = 2; i < 64; ++i)
        continued.receive(join, false);
    reject([&] { continued.receive(publish, true); });
    // Peer-initiated negotiation and subscription can cross our Status.
    auto early = make();
    early.receive(join, false);
    auto out = codec.decode(early.next_write());
    ensure(out.subscriptions == codec.decode(join).subscriptions && out.control &&
               out.control->graft.size() == 1 && out.control->graft.front() == exit_topic,
           "missed early mesh subscription");
    early.receive(join, false);
    ensure(early.next_write().empty(), "repeated mesh GRAFT");
    reject([&] { (void)std::move(early).take(); });
    auto coalesced = join;
    append(coalesced, View(publish).first(1));
    auto held = make();
    (void)held.next_write();
    held.receive(coalesced, false);
    ensure(held.next_write().empty(), "GRAFT halfway through a publication");
    reject([&] { held.receive(View(publish).subspan(1), true); });
    auto unsubscribed = make();
    subscribe(unsubscribed);
    reject([&] { unsubscribed.receive(codec.encode({{{false, exit_topic}}, {}}), false); });
    auto truncated = make();
    subscribe(truncated);
    reject([&] { truncated.receive(part, true); });
    auto unrelated = make();
    subscribe(unrelated);
    reject([&] { unrelated.receive(one_msg("/eth2/8c9f62fe/beacon_block/ssz_snappy", packed), true); });
    auto extra = make();
    subscribe(extra);
    auto trailing = publish;
    append(trailing, join);
    reject([&] { extra.receive(trailing, false); });
    ensure(!extra.complete(), "publication leaked after rejection");
    reject([&] { (void)std::move(extra).take(); });
    reject([&] { extra.receive(publish, true); });
    reject([&] { (void)extra.next_write(); });
    auto flood = make();
    for (usize i = 0; i < 64; ++i)
        flood.receive(join, false);
    reject([&] { flood.receive(join, false); });
}
void scheduled_topics(const gs::Codec &codec) {
    const Spec fulu(false, Fork::Fulu);
    const wire::Topic block{exit_topic.digest, wire::Kind::Block};
    const wire::Topic vote{exit_topic.digest, wire::Kind::Aggregate};
    auto make = [&] {
        const std::array order{block, vote, block};
        return gs::SubscriptionStream(fulu, mainnet_genesis, epoch, order);
    };
    const wire::Topic change{exit_topic.digest, wire::Kind::Change};
    const std::array excess{block, vote, exit_topic, change};
    reject([&] { (void)gs::SubscriptionStream(fulu, mainnet_genesis, epoch, excess); });
    const auto join = codec.encode({{{true, block}, {true, vote}}, {}});
    auto subscribe = [&](auto &stream) {
        ensure(stream.next_write() == join, "mesh topic order or duplicate subscription");
        stream.receive(join, false);
        gs::Rpc expected;
        expected.control.emplace().graft = {block, vote};
        ensure(codec.decode(stream.next_write()) == expected && stream.next_write().empty(),
               "missing or repeated paired GRAFT");
    };
    // These deliberately stand in for signed messages. The stream check
    // concerns routing and framing. Gossip validates SSZ at consumption.
    const auto proposal = one_msg(block.name(), packed);
    const Buffer other{1, 0, 7};
    const auto aggregate = one_msg(vote.name(), other);
    auto frames = proposal;
    append(frames, aggregate);
    append(frames, proposal);
    for (usize n = 0; n <= frames.size(); ++n) {
        auto stream = make();
        subscribe(stream);
        stream.receive(View(frames).first(n), false, 1000);
        stream.receive(View(frames).subspan(n), true, 2000);
        auto receipt = [&](usize end) { return n >= end ? 1000u : 2000u; };
        ensure(stream.pending() == 3 && stream.receipt_ms() == receipt(proposal.size()) &&
                   stream.take() == packed && stream.receipt_ms() == receipt(proposal.size() + aggregate.size()) &&
                   stream.take() == other && stream.receipt_ms() == receipt(frames.size()) &&
                   stream.take() == packed && !stream.complete(),
               "changed interleaved publications or receipt times");
        reject([&] { (void)stream.receipt_ms(); });
    }
    const std::array three{block, vote, exit_topic};
    gs::SubscriptionStream triple(fulu, mainnet_genesis, epoch, three);
    const auto joined = triple.next_write();
    triple.receive(joined, false);
    ensure(codec.decode(triple.next_write()).control.value().graft == std::vector{block, vote, exit_topic},
           "missing third GRAFT");
    triple.receive(proposal, false, 10);
    triple.receive(aggregate, false, 20);
    triple.receive(one_msg(name, packed), true, 30);
    ensure(triple.receipt_ms() == 10 && triple.take() == packed && triple.receipt_ms() == 20 &&
               triple.take() == other && triple.receipt_ms() == 30 && triple.take() == packed,
           "wrong receipt queue for three topics");
    auto wrong = make();
    subscribe(wrong);
    wrong.receive(proposal, false);
    reject([&] { wrong.receive(proposal, false); });
    ensure(!wrong.complete(), "queued publication after wrong topic");
    auto delayed = make();
    (void)delayed.next_write();
    delayed.receive(one_sub(block.name()), false);
    ensure(codec.decode(delayed.next_write()).control.value().graft == std::vector{block},
           "GRAFT before second subscription");
    delayed.receive(proposal, false);
    reject([&] { delayed.receive(aggregate, false); });
    auto pruned = make();
    subscribe(pruned);
    gs::Rpc prune;
    prune.control.emplace().prune.push_back({vote, {}});
    reject([&] { pruned.receive(codec.encode(prune), false); });
    auto left = make();
    subscribe(left);
    reject([&] { left.receive(codec.encode({{{false, vote}}, {}}), false); });
}
void interoperability(const gs::Codec &codec) {
    // Rattle bin/beacon/src/tests/waiting.rs, many_nodes_behind_a_private_address_are_heard:
    // a framed SubOpts followed by a separate anonymous publication of 112
    // equal bytes. Pin the mainnet BPO digest and supply a raw Snappy encoding
    // independently of the writer under test. No consensus signature is implied.
    ensure(gs::protocol == "/meshsub/1.1.0", "wrong mesh protocol");
    auto join = unhex("2e0a2c08011228");
    text_bytes(join, name);
    auto publish = unhex("3712351209700007fe0100ba01002228");
    text_bytes(publish, name);
    const gs::Rpc subscription{{{true, exit_topic}}, {}};
    const gs::Rpc message{{}, {{exit_topic, packed}}};
    ensure(codec.decode(join) == subscription && codec.encode(subscription) == join,
           "subscription protobuf differs");
    for (auto options : {"1800", "2000", "18002000", "20001800"}) {
        auto sub = unhex("0801");
        append(sub, named(0x12, name));
        append(sub, unhex(options));
        ensure(codec.decode(sized(record(0x0a, sub))) == subscription, "Go v1.1 subscription differs");
    }
    ensure(codec.decode(publish) == message && codec.encode(message) == publish,
           "anonymous publication protobuf differs");
    const Spec fulu(false, Fork::Fulu);
    auto data = codec.decode(publish).publish.front().data;
    auto packet = wire::receive(fulu, mainnet_genesis, epoch, name, data);
    ensure(encode(fulu, std::get<SignedVoluntaryExit>(packet.object)) == Buffer(112, 7),
           "changed raw Snappy publication");

    // A different Snappy block encoding of the same SSZ has the same ID.
    Buffer literal{112, 0xf0, 111};
    literal.insert(literal.end(), 112, 7);
    auto other = codec.decode(one_msg(name, literal));
    ensure(other.publish.front().data == literal &&
               wire::gossip_id(fulu, name, literal) == wire::gossip_id(fulu, name, data),
           "GossipSub transport changed the message ID");
    // Protobuf allows opposite field order, including an explicit false flag.
    auto unsub = named(0x12, name);
    append(unsub, Buffer{8, 0});
    auto reverse = named(0x22, name);
    append(reverse, record(0x12, packed));
    auto mixed = record(0x12, reverse);
    append(mixed, record(0x0a, unsub));
    const gs::Rpc expected{{{false, exit_topic}}, {{exit_topic, packed}}};
    ensure(codec.decode(sized(mixed)) == expected && codec.decode(codec.encode(expected)) == expected,
           "mixed RPC or unsubscribe mismatch");
}
void streaming(const gs::Codec &codec) {
    const gs::Rpc rpc{{{true, exit_topic}, {false, exit_topic}}, {{exit_topic, packed}}};
    auto raw = codec.encode(rpc);
    ensure(raw[0] & 128, "expected multibyte frame length");
    auto stream = codec;
    for (usize i = 0; i < raw.size(); ++i) {
        View one = View(raw).subspan(i, 1);
        auto response = stream.next(one);
        ensure(one.empty() && bool(response) == (i + 1 == raw.size()), "fragment consumed incorrectly");
        if (response)
            ensure(*response == rpc, "fragmented RPC differs");
    }
    auto second = one_sub(name);
    auto together = raw;
    append(together, second);
    View input = together;
    ensure(stream.next(input) == rpc && std::ranges::equal(input, second), "ate next RPC");
    ensure(stream.next(input) == codec.decode(second) && input.empty(), "lost second RPC");
    ensure(!stream.next(input), "empty read returned data");
    stream.finish();
    reject([&] { stream.next(input); });
    reject([&] { codec.decode(together); });
    for (usize n = 1; n < raw.size(); ++n) {
        auto partial = codec;
        auto truncated = View(raw).first(n);
        reject([&] { partial.decode(truncated); });
        ensure(!partial.next(truncated) && truncated.empty(), "exposed partial frame");
        reject([&] { partial.finish(); });
    }

    // A valid subscription followed by an empty ControlMessage must fail atomically.
    auto unsupported = second;
    unsupported.front() += 2;
    append(unsupported, Buffer{0x1a, 0});
    reject([&] { codec.decode(unsupported); });
    auto failed = codec;
    View bad = unsupported;
    reject([&] { failed.next(bad); });
    input = second;
    reject([&] { failed.next(input); });
    reject([&] { failed.finish(); });
}
Buffer control_frame(View records) {
    return sized(record(0x1a, records));
}
void controls(const gs::Codec &codec) {
    // libp2p-rattle 9b532036, crates/gossipsub/src/tests.rs::announcements.
    // Frame the single IWANT for [2; 20] independently of the C++ codec.
    auto request = unhex("1a1a1812160a14");
    append(request, Buffer(20, 2));
    gs::MessageId id{};
    id.fill(2);
    gs::Rpc want;
    want.control.emplace().iwant.push_back({{id}});
    ensure(codec.encode(want) == request && codec.decode(request) == want, "Rattle IWANT differs");

    // Nethermind Eth2MessageIdTests.cs as in tests/wire.cpp. Both IDs are opaque
    // to mesh control, including the ID computed in the invalid Snappy domain.
    constexpr std::string_view block = "/eth2/8c9f62fe/beacon_block/ssz_snappy";
    const auto topic = wire::Topic::parse(block);
    const Spec fulu(false, Fork::Fulu);
    const auto a = wire::gossip_id(fulu, block, unhex("051068656c6c6f"));
    const auto b = wire::gossip_id(fulu, block, unhex("ffffffff"));
    const auto ids = unhex("1214d58fc6bfe68c6db632dfb39698a85bdf1ff5975a"
                           "1214baeefcde2929c18a17edafb95a98bd25d7faf18f");
    const auto iwant = unhex("122c0a14baeefcde2929c18a17edafb95a98bd25d7faf18f"
                             "0a14d58fc6bfe68c6db632dfb39698a85bdf1ff5975a");
    gs::Rpc rpc;
    auto &c = rpc.control.emplace();
    c.ihave.push_back({topic, {a, b}});
    c.iwant.push_back({{b, a}});
    c.graft.push_back(exit_topic);
    c.prune.push_back({topic, 300});
    auto offer = named(0x0a, block);
    append(offer, ids);
    auto prune = named(0x0a, block);
    append(prune, unhex("18ac02"));
    const auto graft = record(0x1a, named(0x0a, name));
    auto body = record(0x0a, offer);
    append(body, iwant);
    append(body, graft);
    append(body, record(0x22, prune));
    const auto frame = control_frame(body);
    ensure(codec.encode(rpc) == frame && codec.decode(frame) == rpc, "mesh control protobuf differs");

    // Reverse nested and outer field order, mix in a publication and a
    // subscription, then fragment even the multibyte length prefix.
    offer = ids;
    append(offer, named(0x0a, block));
    prune = unhex("18ac02");
    append(prune, named(0x0a, block));
    body = record(0x22, prune);
    append(body, graft);
    append(body, iwant);
    append(body, record(0x0a, offer));
    auto mixed = record(0x1a, body);
    append(mixed, View(one_msg(name, packed)).subspan(1));
    append(mixed, View(one_sub(name)).subspan(1));
    rpc.publish.push_back({exit_topic, packed});
    rpc.subscriptions.push_back({true, exit_topic});
    auto stream = codec;
    auto raw = sized(mixed);
    for (usize i = 0; i < raw.size(); ++i) {
        auto byte = View(raw).subspan(i, 1);
        auto result = stream.next(byte);
        ensure(byte.empty() && (i + 1 == raw.size() ? result == rpc : !result), "fragmented mesh RPC");
    }
    stream.finish();
    ensure(codec.decode(codec.encode(rpc)) == rpc, "mixed mesh RPC");

    gs::Rpc leave;
    auto &prunes = leave.control.emplace().prune;
    body.clear();
    for (auto suffix : {"", "1800", "18ffffffffffffffffff01"}) {
        auto entry = named(0x0a, name);
        append(entry, unhex(suffix));
        append(body, record(0x22, entry));
    }
    prunes = {{exit_topic, std::nullopt}, {exit_topic, 0}, {exit_topic, UINT64_MAX}};
    ensure(codec.decode(control_frame(body)) == leave && codec.encode(leave) == control_frame(body),
           "PRUNE absent, zero or maximum backoff");
}
void malformed_controls(const gs::Codec &codec) {
    auto bad = [&](View bytes) { reject([&] { codec.decode(control_frame(bytes)); }); };
    const auto topic = named(0x0a, name);
    const auto id = record(0x12, gs::MessageId{});
    auto duplicate = topic;
    append(duplicate, topic);
    bad(record(0x1a, duplicate));
    bad(record(0x22, duplicate));
    append(duplicate, id);
    bad(record(0x0a, duplicate));
    auto twice = record(0x1a, record(0x1a, topic));
    append(twice, record(0x1a, record(0x1a, topic)));
    reject([&] { codec.decode(sized(twice)); });
    bad(record(0x0a, topic));
    bad(record(0x0a, id));
    bad(record(0x22, unhex("1801")));
    bad(record(0x2a, record(0x0a, gs::MessageId{}))); // IDONTWANT requires meshsub 1.2.
    for (auto bytes : {"0a00", "1200", "1a00", "2200", "1a01ff", "12020a14", "1801", "1a8000"})
        bad(unhex(bytes));
    for (usize size : {0, 19, 21}) {
        auto offer = topic;
        append(offer, record(0x12, Buffer(size)));
        bad(record(0x0a, offer));
        bad(record(0x12, record(0x0a, Buffer(size))));
    }
    // Reject PRUNE peer exchange, duplicate backoff, wrong wire type,
    // truncation, non-minimal varints and 64-bit overflow.
    for (auto extra : {"12030a0101", "18001801", "1a0100", "1880", "188000", "18ffffffffffffffffff02",
                       "188080808080808080808001"}) {
        auto prune = topic;
        append(prune, unhex(extra));
        bad(record(0x22, prune));
    }
    gs::Rpc rpc;
    auto &c = rpc.control.emplace();
    reject([&] { codec.encode(rpc); });
    c.ihave.push_back({exit_topic, {}});
    reject([&] { codec.encode(rpc); });
    c.ihave.clear();
    c.iwant.emplace_back();
    reject([&] { codec.encode(rpc); });
    for (auto invalid : {wire::Topic{exit_topic.digest, wire::Kind::Column, 128},
                         wire::Topic{{}, wire::Kind::Exit}}) {
        auto field = named(0x0a, invalid.name());
        bad(record(0x1a, field));
        bad(record(0x22, field));
        append(field, id);
        bad(record(0x0a, field));
        c = {};
        c.graft.push_back(invalid);
        reject([&] { codec.encode(rpc); });
        c = {};
        c.prune.push_back({invalid, 1});
        reject([&] { codec.encode(rpc); });
        c = {};
        c.ihave.push_back({invalid, {gs::MessageId{}}});
        reject([&] { codec.encode(rpc); });
    }
}
void control_limits(const gs::Codec &codec) {
    // Simultaneously saturate both budgets across record kinds. Duplicates
    // are valid on the wire but cannot avoid either accounting limit.
    static_assert(gs::Codec::max_controls == 500 && gs::Codec::max_ids == 5000);
    gs::Rpc rpc;
    auto &c = rpc.control.emplace();
    const gs::MessageId id{};
    c.ihave.push_back({exit_topic, std::vector<gs::MessageId>(4999, id)});
    c.iwant.push_back({{id}});
    c.graft.resize(497, exit_topic);
    c.prune.push_back({exit_topic, 1});
    auto offer = named(0x0a, name);
    const auto have_id = record(0x12, id);
    for (usize i = 0; i < 4999; ++i)
        append(offer, have_id);
    auto tail = record(0x12, record(0x0a, id));
    const auto graft = record(0x1a, named(0x0a, name));
    for (usize i = 0; i < 497; ++i)
        append(tail, graft);
    auto prune = named(0x0a, name);
    append(prune, Buffer{0x18, 1});
    append(tail, record(0x22, prune));
    auto raw = [&] {
        auto body = record(0x0a, offer);
        append(body, tail);
        return control_frame(body);
    };
    ensure(codec.decode(raw()) == rpc && codec.encode(rpc) == raw(), "exact control limits");
    c.ihave.front().ids.push_back(id);
    append(offer, have_id);
    reject([&] { codec.encode(rpc); });
    reject([&] { codec.decode(raw()); });
    c.ihave.front().ids.pop_back();
    offer.resize(offer.size() - have_id.size());
    c.graft.push_back(exit_topic);
    append(tail, graft);
    reject([&] { codec.encode(rpc); });
    reject([&] { codec.decode(raw()); });
}
void malformed(const gs::Codec &codec) {
    for (auto hex : {"", "00", "0100", "020a00", "021200", "021a00", "022200", "01ff", "020a01",
                     "030a0108", "ffffffff10", "808080808000", "8000", "030a8000", "030a8100"})
        reject([&] { codec.decode(unhex(hex)); });
    auto sub = one_sub(name);
    auto overlong = unhex("ae00");
    append(overlong, View(sub).subspan(1));
    reject([&] { codec.decode(overlong); });
    auto bad_size = unhex("2f0aac00");
    append(bad_size, View(sub).subspan(3));
    reject([&] { codec.decode(bad_size); });
    for (auto start : {"", "0802", "088000", "08000801", "1001", "08011200", "08011801", "08012001",
                       "080118001800", "080120002000", "0801188000", "08012800"}) {
        auto bytes = unhex(start);
        append(bytes, named(0x12, name));
        reject([&] { codec.decode(sized(record(0x0a, bytes))); });
    }
    auto data = record(0x12, packed);
    auto topic = named(0x22, name);
    auto msg = data;
    append(msg, topic);
    reject([&] { codec.decode(sized(record(0x12, data))); });
    reject([&] { codec.decode(sized(record(0x12, topic))); });
    // Phase 0 p2p-interface StrictNoSign forbids fields 1, 3, 5 and 6,
    // including their empty encodings. Include unknown and repeated fields.
    for (auto extra : {Buffer{0x0a, 0}, Buffer{0x1a, 0}, Buffer{0x2a, 0}, Buffer{0x32, 0},
                       Buffer{0x2a, 1, 1}, Buffer{0x3a, 0}, Buffer{0x10, 0}, data, topic}) {
        append(extra, msg);
        reject([&] { codec.decode(sized(record(0x12, extra))); });
    }
    for (const auto &bad : {Buffer{}, Buffer{0}, Buffer{112, 2, 0, 0}, unhex("700007fe0100ba010000"),
                            unhex("6f0007fe0100b60100"), unhex("710007fe0100be0100")}) {
        reject([&] { codec.decode(one_msg(name, bad)); });
        reject([&] { codec.encode(gs::Rpc{{}, {{exit_topic, bad}}}); });
    }
    reject([&] { codec.decode(one_msg("/eth2/8c9f62fe/beacon_block/ssz_snappy", packed)); });
}
void topics(const gs::Codec &codec) {
    for (auto topic : {"/eth2/8c9f62fe/unknown/ssz_snappy", "/eth2/8C9F62FE/voluntary_exit/ssz_snappy",
                       "/eth2/8c9f62ff/voluntary_exit/ssz_snappy", "/eth2/8c9f62fe/voluntary_exit/ssz",
                       "/eth2/8c9f62fe/beacon_attestation_00/ssz_snappy",
                       "/eth2/8c9f62fe/beacon_attestation_64/ssz_snappy",
                       "/eth2/8c9f62fe/data_column_sidecar_128/ssz_snappy",
                       "/eth2/8c9f62fe/blob_sidecar_0/ssz_snappy",
                       "/eth2/8c9f62fe/execution_payload/ssz_snappy"}) {
        reject([&] { codec.decode(one_sub(topic)); });
        reject([&] { codec.decode(one_msg(topic, packed)); });
    }
    auto column = wire::Topic{exit_topic.digest, wire::Kind::Column, 127};
    const gs::Rpc join{{{true, column}}, {}};
    auto frame = codec.encode(join);
    ensure(codec.decode(frame) == join, "last column subnet");
    ++column.subnet;
    reject([&] { codec.encode(gs::Rpc{{{true, column}}, {}}); });
    // Both epochs are Fulu. The topic digest changed at a blob parameter update.
    gs::Codec earlier(Spec{}, mainnet_genesis, epoch - 1);
    reject([&] { earlier.decode(frame); });
    reject([&] { earlier.encode(join); });
    reject([&] { gs::Codec(Spec{}, Root{}, epoch).decode(frame); });
    Spec izar;
    izar.epochs[usize(Fork::Heze)] = 505605;
    izar.epochs[usize(Fork::Izar)] = 505610;
    gs::Codec late(izar, mainnet_genesis, 505610);
    auto digest = fork_digest(izar, 505610, mainnet_genesis);
    const gs::Rpc bids{{{true, {digest, wire::Kind::Bid}}}, {}};
    ensure(late.decode(late.encode(bids)) == bids, "Izar bid subscription");
    auto retired = wire::Topic{digest, wire::Kind::Exit};
    reject([&] { late.decode(one_sub(retired.name())); });
    reject([&] { late.encode(gs::Rpc{{}, {{retired, packed}}}); });
}
void limits(const gs::Codec &codec) {
    // max_message_size() includes the varint. Exercise its boundary from
    // the prefix alone without allocating a maximum-sized body.
    constexpr usize limit = 10485760 + 10485760 / 6 + 32 + 1024;
    ensure(codec.max_message_size() == limit, "mainnet message size");
    auto partial = codec;
    auto prefix_only = prefix(limit - 4);
    View in = prefix_only;
    ensure(prefix_only.size() == 4 && !partial.next(in), "rejected exact frame limit");
    reject([&] { partial.finish(); });
    for (auto bad : {prefix(limit - 3), unhex("8080808080"), unhex("8000"), unhex("00")}) {
        auto reader = codec;
        View raw = bad;
        reject([&] { reader.next(raw); });
    }
    reject([&] { codec.encode({}); });
    // Prysm pubsub_filter_test.go checks the topic limit and one past it.
    gs::Rpc many;
    many.subscriptions.resize(500, {true, exit_topic});
    ensure(codec.decode(codec.encode(many)) == many, "500 subscriptions");
    many.subscriptions.push_back({false, exit_topic});
    reject([&] { codec.encode(many); });
    auto record_bytes = one_sub(name);
    Buffer body;
    for (usize i = 0; i < 501; ++i)
        append(body, View(record_bytes).subspan(1));
    reject([&] { codec.decode(sized(body)); });
    many.subscriptions.clear();
    many.publish.resize(gs::Codec::max_publications, {exit_topic, packed});
    ensure(codec.decode(codec.encode(many)) == many, "publication limit");
    many.publish.push_back({exit_topic, packed});
    reject([&] { codec.encode(many); });
    record_bytes = one_msg(name, packed);
    body.clear();
    for (usize i = 0; i <= gs::Codec::max_publications; ++i)
        append(body, View(record_bytes).subspan(1));
    reject([&] { codec.decode(sized(body)); });

    Spec small;
    small.max_payload_size = 112;
    gs::Codec tiny(small, mainnet_genesis, epoch);
    ensure(tiny.max_message_size() == (1u << 20), "minimum message size");
    const gs::Rpc pair{{}, {{exit_topic, packed}, {exit_topic, packed}}};
    reject([&] { tiny.decode(codec.encode(pair)); });
    reject([&] { tiny.encode(pair); });
    // 49 and 50 Snappy literal tags for the same 112 bytes. Only the
    // first fits 32 + 112 + floor(112/6) bytes compressed.
    for (usize count : {49, 50}) {
        Buffer literal{112};
        for (usize i = 0; i < count; ++i) {
            const auto n = 112 * (i + 1) / count - 112 * i / count;
            literal.push_back(u8((n - 1) << 2));
            literal.insert(literal.end(), n, 7);
        }
        const gs::Rpc expected{{}, {{exit_topic, literal}}};
        const auto raw = one_msg(name, literal);
        ensure(codec.decode(raw) == expected, "wrong Snappy limit fixture");
        if (count == 49)
            ensure(tiny.decode(raw) == expected && tiny.encode(expected) == raw, "compressed limit");
        else {
            reject([&] { tiny.decode(raw); });
            reject([&] { tiny.encode(expected); });
        }
    }
    small.max_payload_size = 111;
    reject([&] { gs::Codec(small, mainnet_genesis, epoch).decode(one_msg(name, packed)); });
    small.max_payload_size = 0;
    reject([&] { gs::Codec invalid(small, mainnet_genesis, epoch); });
    small.max_payload_size = (64u << 20) + 1;
    reject([&] { gs::Codec invalid(small, mainnet_genesis, epoch); });
}
} // namespace

int main() try {
    const gs::Codec codec(Spec{}, mainnet_genesis, epoch);
    interoperability(codec);
    remote_subscriptions(codec);
    subscription_stream(codec);
    scheduled_topics(codec);
    streaming(codec);
    controls(codec);
    malformed_controls(codec);
    control_limits(codec);
    malformed(codec);
    topics(codec);
    limits(codec);
    std::cout << "GossipSub v1.1 subscriptions, anonymous publications and mesh controls passed\n";
    return 0;
} catch (const std::exception &e) {
    std::cerr << "gossipsub-test: " << e.what() << '\n';
    return 1;
}
