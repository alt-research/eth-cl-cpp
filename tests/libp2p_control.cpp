// SPDX-License-Identifier: GPL-3.0-only
#include "../src/libp2p_control.hpp"
#include "cl/light.hpp"
#include "cl/multistream.hpp"
#include <iostream>

using namespace cl;
using namespace cl::p2p;
using enum rpc::Protocol;
namespace {
namespace ms = rpc::multistream;
constexpr std::string_view echo = "/ipfs/ping/1.0.0", identify = "/ipfs/id/1.0.0";
constexpr Root genesis{7};
constexpr u64 now = 51;
// Protobuf PublicKey for the compressed secp256k1 generator.
const auto identity =
    unhex("080212210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");

Buffer tokens(std::initializer_list<std::string_view> names) {
    Buffer out;
    for (auto name : names)
        ms::append_token(out, name);
    return out;
}
void expect(const InboundReply &reply, View bytes, bool fin = false) {
    ensure(!reply.reset && reply.finish == fin && std::ranges::equal(reply.data, bytes),
           "unexpected inbound control reply");
}
InboundStream negotiate(const InboundFactory &make, std::string_view protocol) {
    auto stream = make();
    auto offer = tokens({ms::version, protocol});
    expect(stream(offer, false), offer);
    return stream;
}
Buffer success(View body) {
    Buffer result{0};
    wire::append_message(result, body, 256);
    return result;
}

void negotiation(const InboundFactory &make) {
    auto stream = make();
    // Split every token, including a two-byte length prefix.
    auto input = tokens({ms::version, std::string(127, 'x'), rpc::id(Ping)});
    Buffer output;
    for (u8 byte : input) {
        auto reply = stream(Bytes<1>{byte}, false);
        ensure(!reply.reset && !reply.finish, "failed fragmented offer");
        append(output, reply.data);
    }
    ensure(output == tokens({ms::version, "na", rpc::id(Ping)}), "wrong offer fallback");

    auto offers = tokens({ms::version}), replies = offers;
    for (usize i = 1; i < 32; ++i) {
        ms::append_token(offers, "/unknown");
        ms::append_token(replies, "na");
    }
    auto last = offers;
    ms::append_token(last, echo);
    ms::append_token(replies, echo);
    expect(make()(last, false), replies);
    ms::append_token(offers, "/unknown");
    ms::append_token(offers, echo);
    ensure(make()(offers, false).reset, "accepted 33rd offer");
    ensure(make()(tokens({"/multistream/2.0.0", echo}), false).reset, "accepted wrong greeting");
    for (const auto &bad : {Buffer{0}, Buffer{1, '\n'}, Buffer{128}, Buffer{128, 0}, Buffer{129, 8},
                            Buffer{3, '/', '\n', '\n'}, Buffer{2, '/', 'x'}, Buffer{4, 'x'}}) {
        auto raw = tokens({ms::version});
        append(raw, bad);
        ensure(make()(raw, true).reset, "accepted malformed multistream token");
    }
}

void identification(const InboundFactory &make) {
    auto offer = tokens({ms::version, identify});
    auto answer = make()(offer, false); // Identify cannot require a remote FIN.
    View data = answer.data;
    ensure(answer.finish && !answer.reset && data.size() > offer.size() &&
               std::ranges::equal(data.first(offer.size()), offer),
           "missing Identify negotiation or response");
    data = data.subspan(offer.size());
    usize length = 0;
    for (usize i = 0;; ++i) {
        ensure(i < 3 && !data.empty(), "invalid Identify length");
        auto byte = data.front();
        data = data.subspan(1);
        length |= usize(byte & 127) << (7 * i);
        if (!(byte & 128))
            break;
    }
    Buffer field{10, 37}; // Identify.publicKey
    append(field, identity);
    ensure(length == data.size() && !std::ranges::search(data, field).empty(),
           "wrong Identify length or public identity");
    offer.push_back(0);
    ensure(make()(offer, true).reset, "accepted Identify request body");
}

void pings(const InboundFactory &make) {
    auto a = negotiate(make, echo);
    auto b = negotiate(make, rpc::id(Ping));
    Buffer challenges(96);
    for (usize i = 0; i < challenges.size(); ++i)
        challenges[i] = u8(i + 1);
    View bytes = challenges;
    // Lodestar Ping(1). The Ethereum sequence reply must be the local zero.
    auto ping = unhex("08ff060000734e61507059010c00000175de410100000000000000");
    expect(a(bytes.first(17), false), {});
    expect(b(View(ping).first(6), false), {});
    expect(a(bytes.subspan(17, 50), false), bytes.first(64));
    expect(b(View(ping).subspan(6), false), {});
    expect(b({}, true), success(Bytes<8>{}), true);
    expect(a(bytes.last(29), false), bytes.last(32));
    expect(a({}, true), {}, true);
    ensure(negotiate(make, echo)(bytes.first(31), true).reset, "accepted short echo");
    ensure(negotiate(make, echo)(Buffer(8193), false).reset, "oversized stream feed");
    auto large = negotiate(make, rpc::id(Ping));
    expect(large(Buffer(256), false), {});
    ensure(large(Bytes<1>{0}, false).reset, "unbounded control request");

    auto corrupt = ping, trailing = ping;
    corrupt.back() ^= 1;
    append(trailing, ping);
    for (const auto &bad : {Buffer{}, wire::message(Bytes<7>{}, 256), corrupt, trailing})
        ensure(negotiate(make, rpc::id(Ping))(bad, true).reset, "accepted malformed Ping");
}

void goodbyes(const InboundFactory &make) {
    for (u64 reason : {u64(0), u64(3), u64(128), u64(-1)}) {
        auto stream = negotiate(make, rpc::id(Goodbye));
        Bytes<8> body;
        for (usize i = 0; i < body.size(); ++i)
            body[i] = u8(reason >> (8 * i));
        auto request = wire::message(body, 256);
        auto partial = stream(request, false);
        expect(partial, {});
        ensure(partial.disconnect.empty(), "early disconnect before half-close");
        auto reply = stream({}, true);
        expect(reply, success(Bytes<8>{}), true);
        ensure(reply.disconnect == "peer Goodbye (reason " + std::to_string(reason) + ")",
               "lost Goodbye reason");
    }
    auto twice = wire::message(Bytes<8>{3}, 256);
    append(twice, wire::message(Bytes<8>{1}, 256));
    for (const auto &bad : {Buffer{}, wire::message(Bytes<7>{}, 256), twice}) {
        auto reply = negotiate(make, rpc::id(Goodbye))(bad, true);
        ensure(reply.reset && reply.disconnect.empty(), "malformed Goodbye disconnected peer");
    }
}

void metadata(const InboundFactory &make, const Spec &s) {
    auto check = [&](rpc::Protocol method, Fork since, usize length) {
        if (!s.has(since)) {
            auto stream = make();
            expect(stream(tokens({ms::version, rpc::id(method)}), false), tokens({ms::version, "na"}));
            return;
        }
        Buffer raw(length);
        if (method == MetadataV4)
            raw[8] = 1;
        expect(negotiate(make, rpc::id(method))({}, true), success(raw), true);
        ensure(negotiate(make, rpc::id(method))(Buffer{0}, true).reset, "accepted Metadata body");
    };
    check(MetadataV1, Fork::Phase0, 16);
    check(MetadataV2, Fork::Altair, 17);
    check(MetadataV3, Fork::Fulu, 25);
    check(MetadataV4, Fork::Izar, 24);
}

void exercise(Fork fork) {
    Spec s(true, fork);
    for (auto f : FORKS)
        if (f <= fork)
            s.epochs[usize(f)] = 0;
    auto method = s.has(Fork::Fulu) ? StatusV2 : StatusV1;
    wire::Status local{fork_digest(s, now / s.slots_per_epoch, genesis), Root{1}, 3, Root{2}, 49, {}};
    if (method == StatusV2)
        local.earliest_available_slot = 50;
    auto initial = rpc::Request{method, local}.write(s);
    auto make = control_streams(s, genesis, now, method, initial, identity);
    metadata(make, s);
    goodbyes(make);

    auto remote = local;
    remote.head_slot = now;
    remote.head_root = Root{3};
    if (method == StatusV2)
        remote.earliest_available_slot = 1;
    auto request = rpc::Request{method, remote}.write(s);
    auto stream = negotiate(make, rpc::id(method));
    expect(stream(View(request).first(1), false), {});
    expect(stream(View(request).subspan(1), false), {});
    // The crossed reply describes our own checkpoint, never the sender's.
    expect(stream({}, true), success(local.encode()), true);
    auto reject = [&](wire::Status bad) {
        auto data = rpc::Request{method, bad}.write(s);
        ensure(negotiate(make, rpc::id(method))(data, true).reset, "accepted incompatible Status");
    };
    auto future = remote, wrong = remote, conflict = remote, empty = remote;
    ++future.head_slot;
    wrong.fork_digest[0] ^= 1;
    conflict.finalized_root[0] ^= 1;
    empty.head_root = {};
    reject(future);
    reject(wrong);
    reject(conflict);
    reject(empty);
    auto observed = now + 1;
    auto live = control_streams(s, genesis, now, method, initial, identity,
                                [&] { return observed; });
    auto advanced = rpc::Request{method, future}.write(s);
    expect(negotiate(live, rpc::id(method))(advanced, true), success(local.encode()), true);
    observed = now - 1;
    ensure(negotiate(live, rpc::id(method))(request, true).reset, "accepted clock rollback");
    auto partial = View(request).first(request.size() - 1);
    ensure(negotiate(make, rpc::id(method))(partial, true).reset, "accepted truncated Status");
    // A rejected stream cannot affect the next one. Negotiate, request,
    // and half-close in a single feed, falling back on pre-Fulu networks.
    auto offer = tokens({ms::version}), reply = offer;
    if (method == StatusV1) {
        ms::append_token(offer, rpc::id(StatusV2));
        ms::append_token(reply, "na");
    }
    ms::append_token(offer, rpc::id(method));
    ms::append_token(reply, rpc::id(method));
    append(offer, request);
    append(reply, success(local.encode()));
    expect(make()(offer, true), reply, true);
    if (fork == Fork::Izar) {
        negotiation(make);
        identification(make);
        pings(make);
    }
}
} // namespace

int main() try {
    for (auto f : {Fork::Phase0, Fork::Altair, Fork::Fulu, Fork::Izar})
        exercise(f);
    std::cout << "Inbound Identify, Ping, crossed Status and fork-specific metadata passed\n";
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
