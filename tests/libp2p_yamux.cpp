// SPDX-License-Identifier: GPL-3.0-only
#include "../src/libp2p_yamux.hpp"
#include <iostream>

using namespace cl;
using cl::p2p::InboundReply;
using cl::p2p::Yamux;
namespace {
// go-yamux/v5 v5.1.0 spec.md and const.go. Construct the peer's bytes
// independently, including malformed frames that no local encoder should emit.
constexpr u32 credit = 256 * 1024;
constexpr u8 update = 1, ping = 2;
constexpr u16 syn = 1, ack = 2, fin = 4, rst = 8;

void frame(Buffer &out, u8 type, u16 flags, u32 id, u32 length = 0) {
    out.insert(out.end(), {0, type, u8(flags >> 8), u8(flags)});
    for (u32 n : {id, length})
        for (int shift : {24, 16, 8, 0})
            out.push_back(u8(n >> shift));
}
void payload(Buffer &out, u16 flags, u32 id, View bytes) {
    frame(out, 0, flags, id, u32(bytes.size()));
    out.insert(out.end(), bytes.begin(), bytes.end());
}
void rejects(auto fn, std::string_view why) {
    try {
        fn();
    } catch (const Invalid &error) {
        ensure(std::string_view(error.what()).find(why) != std::string_view::npos, error.what());
        return;
    }
    throw Invalid("missing yamux rejection");
}

struct Script {
    Buffer input, output;
    usize cursor{};
    bool write_failure{};
    p2p::IO io() {
        return {[this](View bytes) {
                    ensure(!write_failure, "transport write failed");
                    output.insert(output.end(), bytes.begin(), bytes.end());
                },
                [this](std::span<u8> dst) {
                    ensure(dst.size() <= input.size() - cursor, "transport truncated");
                    // Simulate an IO adapter reassembling split Noise records.
                    while (!dst.empty()) {
                        auto n = std::min(dst.size(), 4093 - cursor % 4093);
                        std::copy_n(input.data() + cursor, n, dst.data());
                        cursor += n;
                        dst = dst.subspan(n);
                    }
                }};
    }
    void check(const Buffer &expected) const {
        ensure(cursor == input.size(), "unconsumed peer frames");
        ensure(output == expected, "wrong yamux wire bytes");
    }
};

void sequential() {
    Script s;
    Yamux mux(s.io());
    Bytes<1> one{};
    rejects([&] { mux.read(one); }, "closed");
    mux.open();
    // Literal WindowUpdate SYN, stream 1, no extra credit.
    Buffer expected{0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0};
    mux.write({});
    ensure(!mux.read({}), "zero length read");
    mux.write(Bytes<2>{1, 2});
    payload(expected, 0, 1, Bytes<2>{1, 2});
    mux.close_write();
    frame(expected, update, fin, 1);
    s.check(expected); // No ACK wait before sending or half-closing.
    rejects([&] { mux.write(one); }, "closed");
    rejects([&] { mux.open(); }, "unfinished");
    frame(s.input, ping, syn, 0, 0x87654321);
    frame(expected, ping, ack, 0, 0x87654321);
    // An unsolicited go-libp2p stream sends Identify negotiation before
    // receiving our RST. A second stream sends data directly with SYN.
    frame(s.input, update, syn, 2);
    frame(expected, update, rst, 2);
    payload(s.input, 0, 2, Bytes<4>{3, '/', 'x', '\n'});
    payload(s.input, syn | fin, 4, Bytes<1>{42});
    frame(expected, update, rst, 4);
    frame(s.input, update, ack, 1, 1024);
    frame(s.input, update, rst, 2, UINT32_MAX);
    payload(s.input, fin, 1, Bytes<2>{7, 8});
    mux.read_exact(one);
    ensure(one[0] == 7, "mixed inbound stream");
    rejects([&] { mux.open(); }, "unfinished");
    ensure(mux.read(one) == 1 && one[0] == 8 && !mux.read(one), "FIN before buffered bytes");
    mux.open();
    frame(expected, update, syn, 3);
    frame(s.input, update, 0, 1, 123); // credit in flight for previous request
    payload(s.input, ack, 3, Bytes<1>{9});
    frame(s.input, update, fin, 3);
    ensure(mux.read(one) == 1 && one[0] == 9 && !mux.read(one), "second reply");
    rejects([&] { mux.open(); }, "unfinished");
    mux.write(one); // Remote FIN does not close the local writer.
    payload(expected, 0, 3, one);
    mux.close_write();
    frame(expected, update, fin, 3);
    mux.open();
    frame(expected, update, syn, 5);
    frame(s.input, update, ack | fin, 5);
    ensure(!mux.read(one), "empty reply");
    mux.close_write();
    frame(expected, update, fin, 5);
    s.check(expected);
}

Buffer pattern(usize n) {
    Buffer bytes(n);
    for (usize i = 0; i < n; ++i)
        bytes[i] = u8(i * 31 + i / 199);
    return bytes;
}

void incoming() {
    Script s;
    Buffer expected;
    usize opened = 0, calls = 0;
    Yamux mux(s.io(), [&] {
        return [&, id = u8(++opened), saved = Buffer{}](View bytes, bool eof) mutable -> InboundReply {
            ++calls;
            saved.insert(saved.end(), bytes.begin(), bytes.end());
            if (saved.empty())
                return {}; // Incomplete request at EOF.
            if (saved.front() == 0xff)
                return {{99}, true, true}; // Reset must suppress even a final reply.
            if (eof || saved.front() == 0xfe)
                return {std::move(saved), true};
            return {{id}}; // Incremental negotiation before reading the rest.
        };
    });
    mux.open();
    mux.close_write();
    frame(expected, update, syn, 1);
    frame(expected, update, fin, 1);
    frame(s.input, update, syn, 2, 1024);
    frame(expected, update, ack, 2);
    payload(s.input, 0, 2, Bytes<1>{11});
    payload(expected, 0, 2, Bytes<1>{1});
    payload(s.input, syn | fin, 4, Bytes<2>{22, 23});
    frame(expected, update, ack, 4);
    payload(expected, 0, 4, Bytes<2>{22, 23});
    frame(expected, update, fin, 4);
    payload(s.input, ack | fin, 1, Bytes<1>{42});
    Bytes<1> one;
    ensure(mux.read(one) == 1 && one[0] == 42 && !mux.read(one), "mixed peer request and reply");
    s.check(expected);

    // The unfinished peer decoder survives the change of outbound ID.
    mux.open();
    frame(expected, update, syn, 3);
    payload(s.input, 0, 2, Bytes<1>{12});
    payload(expected, 0, 2, Bytes<1>{1});
    frame(s.input, update, fin, 2);
    payload(expected, 0, 2, Bytes<2>{11, 12});
    frame(expected, update, fin, 2);
    // Finish before the peer. Data in flight, late FIN and RST must not
    // call a retired decoder, consume the next request, or elicit more replies.
    payload(s.input, syn, 6, Bytes<1>{0xfe});
    frame(expected, update, ack, 6);
    payload(expected, 0, 6, Bytes<1>{0xfe});
    frame(expected, update, fin, 6);
    payload(s.input, fin, 6, Bytes<1>{44});
    frame(s.input, update, rst, 6, UINT32_MAX);
    payload(s.input, syn, 8, Bytes<1>{0xff});
    frame(expected, update, ack, 8);
    frame(expected, update, rst, 8);
    payload(s.input, 0, 8, Bytes<1>{55});
    frame(s.input, update, rst, 8);
    // A peer reset carrying bytes must be drained without reporting EOF.
    frame(s.input, update, syn, 10);
    frame(expected, update, ack, 10);
    payload(s.input, rst, 10, Bytes<1>{66});
    frame(s.input, update, syn | fin, 12);
    frame(expected, update, ack, 12);
    frame(expected, update, rst, 12);
    payload(s.input, ack | fin, 3, Bytes<1>{43});
    ensure(mux.read(one) == 1 && one[0] == 43 && !mux.read(one), "lost reply after inbound reset");
    ensure(opened == 6 && calls == 7, "unexpected decoder lifetime");
    s.check(expected);
}

void incoming_limits() {
    Script s;
    Buffer expected;
    auto reply = pattern(32 * 1024);
    usize opened = 0, calls = 0;
    Yamux mux(s.io(), [&] {
        ++opened;
        return [&](View, bool) -> InboundReply {
            ++calls;
            return {reply};
        };
    });
    mux.open();
    frame(expected, update, syn, 1);
    for (u32 id = 2; id <= 18; id += 2) {
        frame(s.input, update, syn, id);
        frame(expected, update, id == 18 ? rst : ack, id);
    }
    frame(s.input, update, rst, 2, UINT32_MAX);
    frame(s.input, update, syn, 20); // Reset released a decoder.
    frame(expected, update, ack, 20);
    payload(s.input, 0, 20, pattern(65537));
    frame(expected, update, rst, 20);
    // Two fragmented replies fit. Reject the third before sending any of it.
    for (usize i = 0; i < 3; ++i) {
        payload(s.input, 0, 4, Bytes<1>{42});
        if (i == 2)
            frame(expected, update, rst, 4);
        else {
            payload(expected, 0, 4, View(reply).first(16384));
            payload(expected, 0, 4, View(reply).last(16384));
        }
    }
    frame(s.input, update, ack | fin, 1);
    Bytes<1> one;
    ensure(!mux.read(one) && opened == 9 && calls == 3, "inbound yamux limits");
    s.check(expected);
}

void subscription() {
    Script s;
    Buffer expected;
    usize opened = 0, streamed = 0, control = 0, ends = 0;
    Yamux mux(s.io(), [&] {
        return [&, id = ++opened](View bytes, bool eof) -> InboundReply {
            ensure(bytes.size() <= 8192, "oversize yamux subscription fragment");
            if (id == 2) {
                control += bytes.size();
                return {};
            }
            bool negotiate = !streamed;
            streamed += bytes.size();
            ends += eof;
            return {{}, eof, false, {}, negotiate};
        };
    }, true);
    mux.open();
    frame(expected, update, syn, 1);
    frame(s.input, update, ack, 1);
    // Negotiation and data arrive together. Do not refill until half of
    // the window has actually been delivered. Pump exactly one frame.
    payload(s.input, syn, 2, pattern(credit / 2 - 1));
    mux.pump_inbound();
    ensure(s.cursor == 12 && !opened, "overread yamux control frame");
    mux.pump_inbound();
    frame(expected, update, ack, 2);
    s.check(expected);
    payload(s.input, 0, 2, Bytes<1>{42});
    frame(expected, update, 0, 2, credit / 2);
    mux.pump_inbound();
    payload(s.input, 0, 2, pattern(credit));
    frame(expected, update, 0, 2, credit);
    mux.pump_inbound();
    // No additional receive credit for another stream on this connection.
    payload(s.input, syn, 4, pattern(65537));
    frame(expected, update, ack, 4);
    frame(expected, update, rst, 4);
    mux.pump_inbound();
    frame(s.input, ping, syn, 0, 3);
    frame(expected, ping, ack, 0, 3);
    mux.pump_inbound();
    payload(s.input, fin, 2, pattern(credit / 2));
    frame(expected, update, fin, 2);
    mux.pump_inbound();
    ensure(streamed == 2 * credit && control == 65536 && ends == 1,
           "wrong yamux subscription delivery");
    s.check(expected);
}

void subscription_half_close() {
    // FIN can share the final protocol answer or arrive in its own
    // WindowUpdate or empty DATA. The reverse stream still carries gossip.
    for (unsigned mode = 0; mode < 3; ++mode) {
        Script s;
        Buffer expected, received;
        Yamux mux(s.io(), [&] {
            return [&](View bytes, bool eof) -> InboundReply {
                received.insert(received.end(), bytes.begin(), bytes.end());
                return {{}, eof, false, {}, true};
            };
        }, true);
        mux.open();
        frame(expected, update, syn, 1);
        payload(s.input, mode ? ack : ack | fin, 1, Bytes<1>{7});
        Bytes<1> answer;
        mux.read_exact(answer);
        ensure(answer[0] == 7, "lost yamux negotiation bytes");
        if (mode) {
            frame(s.input, mode == 1 ? update : 0, fin, 1);
            mux.pump_inbound();
        }
        ensure(!mux.read(answer), "expected yamux half-close");
        // Credit for our writes can still arrive after the peer's FIN.
        frame(s.input, update, 0, 1, 1024);
        mux.pump_inbound();
        payload(s.input, syn, 2, Bytes<1>{8});
        frame(expected, update, ack, 2);
        mux.pump_inbound();
        mux.write(Bytes<1>{9});
        payload(expected, 0, 1, Bytes<1>{9});
        payload(s.input, fin, 2, Bytes<1>{10});
        frame(expected, update, fin, 2);
        mux.pump_inbound();
        ensure(received == Buffer{8, 10}, "yamux half-close interrupted reverse stream");
        s.check(expected);
    }
}

void subscription_limits() {
    auto receive = [] {
        return [](View, bool eof) -> InboundReply { return {{}, eof, false, {}, true}; };
    };
    Script s;
    Yamux mux(s.io(), receive, true);
    mux.open();
    Buffer expected;
    frame(expected, update, syn, 1);
    frame(expected, update, ack, 2);
    auto chunk = pattern(credit);
    for (unsigned i = 0; i < 64; ++i) {
        s.input.clear();
        s.cursor = 0;
        payload(s.input, i ? 0 : syn, 2, chunk);
        if (i < 63)
            frame(expected, update, 0, 2, credit);
        mux.pump_inbound();
        s.check(expected);
    }
    frame(s.input, 0, 0, 2, 1);
    rejects([&] { mux.pump_inbound(); }, "inbound yamux window");
    for (bool duplicate : {false, true}) {
        Script p;
        Yamux receiver(p.io(), receive, duplicate);
        receiver.open();
        payload(p.input, syn, 2, Bytes<1>{9});
        if (duplicate) {
            receiver.pump_inbound();
            payload(p.input, syn, 4, Bytes<1>{9});
        }
        rejects([&] { receiver.pump_inbound(); }, "unexpected inbound streaming");
    }
    for (unsigned fault = 0; fault < 7; ++fault) {
        Script p;
        Yamux receiver(p.io(), receive, true);
        receiver.open();
        frame(p.input, update, ack | fin, 1);
        Bytes<1> byte;
        ensure(!receiver.read(byte), "unexpected yamux reply");
        receiver.close_write();
        receiver.open();
        frame(p.input, update, rst, 1); // harmless late control for status
        receiver.pump_inbound();
        payload(p.input, fault == 4 || fault == 6 ? ack | fin : ack, 3, pattern(fault == 3 ? 2 : 1));
        receiver.read_exact(byte);
        if (fault == 0 || fault == 4)
            payload(p.input, 0, 3, byte);
        if (fault == 1) {
            frame(p.input, update, fin, 3);
            receiver.pump_inbound();
            frame(p.input, update, fin, 3); // duplicate half-close
        }
        if (fault == 2 || fault == 6)
            frame(p.input, update, rst, 3);
        if (fault == 5) {
            payload(p.input, syn, 2, byte);
            receiver.pump_inbound();
            frame(p.input, update, rst, 2);
        }
        const auto error = fault == 1 ? "after FIN" :
                           fault == 2 || fault == 5 || fault == 6 ? "reset" : "subscription";
        rejects([&] { receiver.pump_inbound(); }, error);
        rejects([&] { receiver.open(); }, "failed yamux session");
    }
}

void large_reply() {
    Script s;
    Yamux mux(s.io());
    Buffer expected;
    mux.open();
    frame(expected, update, syn, 1);
    mux.close_write();
    frame(expected, update, fin, 1);
    auto bytes = pattern(4 * credit + 7);
    frame(s.input, update, ack, 1);
    for (usize start = 0; start < 4 * credit; start += credit) {
        // One frame can span multiple encrypted records. Reading only part
        // of it must not immediately return the entire receive window.
        payload(s.input, 0, 1, View(bytes).subspan(start, credit));
        for (int part : {0, 1}) {
            Buffer half(credit / 2);
            mux.read_exact(std::span(half).first(half.size() - 1));
            ensure(s.output == expected, "premature receive credit");
            mux.read_exact(std::span(half).last(1));
            frame(expected, update, 0, 1, credit / 2);
            ensure(std::equal(half.begin(), half.end(), bytes.begin() + start + part * half.size()),
                   "wrong large reply");
        }
    }
    payload(s.input, 0, 1, View(bytes).subspan(4 * credit, 2));
    payload(s.input, fin, 1, View(bytes).last(5));
    Bytes<7> suffix;
    mux.read_exact(suffix);
    ensure(std::equal(suffix.begin(), suffix.end(), bytes.end() - 7) && !mux.read(suffix),
           "read_exact across DATA frames");
    s.check(expected);
}

void bulk_reply() {
    constexpr u32 limit = 4 * 1024 * 1024;
    Script s;
    Yamux mux(s.io());
    Buffer expected;
    mux.open(Yamux::Reply::Bulk);
    frame(expected, update, syn, 1, limit - credit);
    mux.close_write();
    frame(expected, update, fin, 1);
    auto bytes = pattern(limit);
    payload(s.input, ack, 1, bytes);
    Buffer received(limit);
    mux.read_exact(std::span(received).first(limit / 2 - 1));
    ensure(s.output == expected, "premature bulk credit");
    mux.read_exact(std::span(received).subspan(limit / 2 - 1, 1));
    frame(expected, update, 0, 1, limit / 2);
    s.check(expected);
    mux.read_exact(std::span(received).last(limit / 2));
    frame(expected, update, 0, 1, limit / 2);
    frame(s.input, update, fin, 1);
    ensure(received == bytes && !mux.read(received), "wrong bulk reply");
    mux.open();
    frame(expected, update, syn, 3);
    s.check(expected);
    frame(s.input, 0, ack, 3, credit + 1);
    rejects([&] { mux.read(received); }, "receive window");

    // A wider receive window must not increase outbound send credit,
    // or allow a peer to exceed it while our writer is blocked.
    Script other;
    Yamux blocked(other.io());
    blocked.open(Yamux::Reply::Bulk);
    payload(other.input, ack, 1, bytes);
    frame(other.input, 0, 0, 1, 1);
    rejects([&] { blocked.write(pattern(credit + 1)); }, "receive window");
}

void blocked_writer() {
    Script s;
    Yamux mux(s.io(), [] {
        return [](View, bool eof) -> InboundReply { return {{88}, eof}; };
    });
    Buffer expected;
    mux.open();
    frame(expected, update, syn, 1);
    auto request = pattern(2 * credit + 1);
    auto reply = pattern(credit + credit / 2);
    mux.write(View(request).first(credit));
    ensure(!s.cursor, "initial credit unexpectedly blocked");
    payload(s.input, ack, 1, View(reply).first(credit));
    Buffer result(reply.size());
    mux.read_exact(std::span(result).first(credit / 2));
    // Wait for credit with a partially consumed reply buffered. The peer
    // finishes its half and grants additional credit after FIN.
    payload(s.input, fin, 1, View(reply).last(credit / 2));
    frame(s.input, update, syn | fin, 2);
    frame(s.input, update, 0, 1, credit);
    frame(s.input, update, 0, 1, 1);
    mux.write(View(request).subspan(credit));
    mux.close_write();
    mux.read_exact(std::span(result).subspan(credit / 2));
    ensure(result == reply && !mux.read(result), "buffered reply lost during write");
    for (usize off = 0; off < 2 * credit; off += 16384) {
        if (off == credit) {
            frame(expected, update, 0, 1, credit / 2);
            frame(expected, update, ack, 2);
            payload(expected, 0, 2, Bytes<1>{88});
            frame(expected, update, fin, 2);
        }
        payload(expected, 0, 1, View(request).subspan(off, 16384));
    }
    payload(expected, 0, 1, View(request).last(1));
    frame(expected, update, fin, 1);
    s.check(expected);
}

void goodbye() {
    for (bool closed : {false, true}) {
        Script s;
        Yamux mux(s.io(), [&] {
            return [&](View, bool eof) -> InboundReply {
                ensure(eof, "expected Goodbye FIN");
                s.write_failure = closed;
                return {{7}, true, false, "peer Goodbye (reason 3)"};
            };
        });
        mux.open();
        frame(s.input, update, syn | fin, 2);
        Bytes<1> one;
        rejects([&] { mux.read(one); }, closed ? "reason 3) during reply" : "peer Goodbye (reason 3)");
        rejects([&] { mux.open(); }, "failed yamux session");
        Buffer expected;
        frame(expected, update, syn, 1);
        frame(expected, update, ack, 2);
        if (!closed) {
            payload(expected, 0, 2, Bytes<1>{7});
            frame(expected, update, fin, 2);
        }
        s.check(expected);
    }
}

void failures() {
    auto bad = [](auto setup, std::string_view why) {
        Script s;
        Yamux mux(s.io());
        mux.open();
        setup(s.input);
        Bytes<1> byte;
        rejects([&] { mux.read_exact(byte); }, why);
        rejects([&] { mux.open(); }, "failed yamux session");
    };
    auto malformed = [&](u8 type, u16 flags, u32 id, u32 length, std::string_view why) {
        bad([&](Buffer &b) { frame(b, type, flags, id, length); }, why);
    };
    malformed(4, 0, 0, 0, "invalid yamux frame");
    malformed(3, 0, 0, 0, "GOAWAY (code 0)");
    malformed(3, 0, 0, 2, "GOAWAY (code 2)");
    malformed(3, 0, 1, 0, "invalid yamux GOAWAY");
    malformed(ping, syn, 1, 0, "ping");
    malformed(ping, syn | ack, 0, 0, "ping");
    malformed(update, rst, 1, UINT32_MAX, "reset");
    malformed(0, rst, 1, 0, "reset");
    malformed(update, syn, 1, 0, "parity");
    malformed(update, 0x100, 1, 0, "header");
    malformed(update, rst | fin, 1, 0, "header");
    malformed(update, ack, 0, 0, "header");
    malformed(update, ack, 3, 0, "wrong yamux stream");
    malformed(update, ack, 1, UINT32_MAX, "send window");
    malformed(0, ack, 1, credit + 1, "receive window");
    malformed(0, syn, 2, credit + 1, "inbound yamux window");
    malformed(update, syn | ack, 2, 0, "unexpected inbound yamux ACK");
    malformed(0, 0, 2, 1, "unknown inbound");
    malformed(0, 0, 1, 1, "missing yamux ACK");
    malformed(0, ack, 1, 42, "transport truncated");
    malformed(0, ack | fin, 1, 0, "truncated yamux stream");
    bad([](Buffer &b) { b.resize(11); }, "transport truncated");
    bad([](Buffer &b) { b.resize(12, 1); }, "invalid yamux frame");
    bad([](Buffer &b) {
        frame(b, update, ack, 1);
        frame(b, update, ack, 1);
    }, "duplicate yamux ACK");
    bad([](Buffer &b) {
        frame(b, update, syn, 2);
        frame(b, update, syn, 2);
    }, "duplicate inbound");
    bad([](Buffer &b) {
        frame(b, update, syn | fin, 2);
        frame(b, 0, 0, 2, 1);
    }, "inbound yamux window");
    bad([](Buffer &b) {
        for (u32 i = 1; i <= 65; ++i)
            frame(b, update, syn, i * 2);
    }, "too many inbound");
    bad([](Buffer &b) {
        for (u32 i = 0; i < 256; ++i)
            frame(b, ping, syn, 0, i);
    }, "control frames");
    for (bool early_fin : {false, true}) {
        Script s;
        Yamux mux(s.io());
        mux.open();
        // No further receive credit until the queued data is consumed.
        payload(s.input, early_fin ? ack | fin : ack, 1, pattern(credit));
        frame(s.input, 0, 0, 1, 1);
        rejects([&] { mux.write(pattern(credit + 1)); }, early_fin ? "after FIN" : "receive window");
    }
    Script s;
    Yamux mux(s.io());
    s.write_failure = true;
    rejects([&] { mux.open(); }, "transport write failed");
    rejects([&] { mux.open(); }, "failed yamux session");
}
} // namespace

int main() {
    try {
        sequential();
        goodbye();
        incoming();
        incoming_limits();
        subscription();
        subscription_half_close();
        subscription_limits();
        large_reply();
        bulk_reply();
        blocked_writer();
        failures();
        std::cout << "Yamux stream reuse, flow control, inbound refusal and malformed frames checked\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
