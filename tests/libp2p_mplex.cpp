// SPDX-License-Identifier: GPL-3.0-only
#include "../src/libp2p_mplex.hpp"
#include <iostream>

using namespace cl;
using cl::p2p::InboundReply;
using cl::p2p::Mplex;
namespace {
void rejects(auto fn, std::string_view reason) {
    try {
        fn();
    } catch (const Invalid &e) {
        ensure(std::string_view(e.what()).find(reason) != std::string_view::npos, e.what());
        return;
    }
    throw Invalid("missing mplex rejection");
}

struct Script {
    Buffer input, output;
    usize cursor{};
    bool fail_writes{};
    p2p::IO transport() {
        return {[this](View bytes) {
                    ensure(!fail_writes, "transport write failed");
                    output.insert(output.end(), bytes.begin(), bytes.end());
                },
                [this](std::span<u8> dst) {
                    ensure(dst.size() <= input.size() - cursor, "transport truncated");
                    // IO reassembles Noise records independent of frame boundaries.
                    while (!dst.empty()) {
                        auto n = std::min(dst.size(), 65519 - cursor % 65519);
                        std::copy_n(input.data() + cursor, n, dst.data());
                        cursor += n;
                        dst = dst.subspan(n);
                    }
                }};
    }
    void check(const Buffer &expected) const {
        ensure(cursor == input.size(), "unread mplex frames");
        ensure(output == expected, "wrong mplex wire bytes");
    }
};

void directions() {
    Script s;
    Mplex mux(s.transport());
    Bytes<1> one{};
    rejects([&] { mux.read(one); }, "closed");
    mux.open();
    mux.write({});
    ensure(!mux.read({}), "zero-length read");
    mux.write(Bytes<2>{7, 8});
    mux.close_write();
    // go-mplex v0.7.0 NewNamedStream, streamID.header and CloseWrite.
    Buffer expected{0, 1, '0', 2, 2, 7, 8, 4, 0};
    s.check(expected);
    rejects([&] { mux.write(one); }, "closed");
    rejects([&] { mux.close_write(); }, "closed");
    rejects([&] { mux.open(); }, "unfinished");
    s.input = {0, 1, '0',          // peer's stream 0, same number as our request
               2, 3, 'i', 'd', 0, // data already sent before our reset
               1, 0,              // empty reply fragment is not EOF
               1, 1, 17,          // first response byte
               4, 0,              // peer closes its own stream 0
               0x80, 1, 0,        // peer opens stream 16, empty name
               0x86, 1, 0,        // peer resets 16
               1, 2, 34, 51,      // rest of our response
               3, 0};             // peer closes our stream 0
    Bytes<2> pair;
    mux.read_exact(pair);
    ensure(pair == Bytes<2>{17, 34}, "mixed stream directions");
    rejects([&] { mux.open(); }, "unfinished");
    ensure(mux.read(one) == 1 && one[0] == 51 && !mux.read(one), "incorrect end of reply");
    expected.insert(expected.end(), {5, 0, 0x85, 1, 0});
    s.check(expected);
    mux.open();
    s.input.insert(s.input.end(), {5, 0, 11, 0}); // delayed reset of 0, empty reply on 1
    ensure(!mux.read(one) && !mux.read(one), "empty reply");
    rejects([&] { mux.open(); }, "unfinished");
    mux.write(one); // Peer close is independent of our local writer.
    mux.close_write();
    expected.insert(expected.end(), {8, 1, '1', 10, 1, 51, 12, 0});
    s.check(expected);
}

void varint(Buffer &out, u64 n) {
    do {
        const u8 low = u8(n % 128);
        n /= 128;
        out.push_back(n ? low + 128 : low);
    } while (n);
}

void interleaved() {
    Script s;
    usize opened = 0;
    Mplex mux(s.transport(), [&] {
        const usize index = opened++;
        return [index, seen = Buffer{}](View bytes, bool eof) mutable -> InboundReply {
            seen.insert(seen.end(), bytes.begin(), bytes.end());
            if (index == 1) {
                ensure(!eof && seen == Buffer{'I'}, "Identify received stream name or late frame");
                return {{'i'}, true};
            }
            ensure(index == 0 && !seen.empty(), "unexpected inbound callback");
            if (eof) {
                ensure(bytes.empty() && seen == Buffer{'s', 't'}, "incomplete inbound request");
                return {{'o', 'k'}, true};
            }
            ensure(bytes.size() == 1, "unexpected request fragment");
            if (seen.size() == 1)
                return {{'S'}}; // protocol negotiation, keep reading until peer EOF
            return {};
        };
    });
    mux.open();
    mux.close_write();
    s.input = {0, 1, '0', 8, 2, 'i', 'd', // peer streams 0 and 1, names excluded from callbacks
               2, 1, 's', 1, 1, 'a',      // inbound negotiation, outbound reply on the same ID
               10, 1, 'I',                // finish early on peer stream 1
               10, 1, 'x', 12, 0, 14, 0,  // in-flight bytes, close and reset after our close
               2, 0, 3, 0};               // empty data is not EOF; our first reply ends
    Bytes<1> byte;
    ensure(mux.read(byte) == 1 && byte[0] == 'a' && !mux.read(byte), "mixed mplex directions");
    Buffer expected{0, 1, '0', 4, 0, 1, 1, 'S', 9, 1, 'i', 11, 0};
    s.check(expected);
    // Peer stream 0 survives the end of our first request. Our new stream
    // uses the same numeric ID as the already retired peer stream 1.
    mux.open();
    mux.close_write();
    s.input.insert(s.input.end(), {2, 1, 't', 4, 0, 9, 1, 'b', 11, 0});
    ensure(mux.read(byte) == 1 && byte[0] == 'b' && !mux.read(byte), "lost second mplex reply");
    expected.insert(expected.end(), {8, 1, '1', 12, 0, 1, 2, 'o', 'k', 3, 0});
    s.check(expected);
    ensure(opened == 2, "inbound mplex handler was recreated");
}

void inbound_resets() {
    Script s;
    usize opened = 0, calls = 0;
    Mplex mux(s.transport(), [&]() -> p2p::InboundStream {
        const usize id = opened++;
        if (id == 3)
            return {}; // declined by the factory
        return [&, id](View bytes, bool eof) -> InboundReply {
            ++calls;
            if (!id) {
                ensure(eof && bytes.empty(), "missing empty inbound EOF");
                return {}; // incomplete request on EOF
            }
            ensure(!eof && bytes.size() == 1, "unexpected callback after reset");
            if (id == 1)
                return {{42}, true, true}; // reset wins, even over a complete reply
            ensure(id == 2, "refused stream was dispatched");
            return {}; // peer resets while the handler is still waiting
        };
    });
    mux.open();
    s.input = {0, 0, 4, 0,                      // early close
               8, 0, 10, 1, 1, 10, 1, 2, 12, 0, // local reset, more bytes, remote close
               16, 0, 18, 1, 3, 22, 0, 20, 0,   // remote reset, late close
               24, 0, 26, 1, 4, 30, 0,          // declined stream
               1, 1, 99, 3, 0};
    Bytes<1> byte;
    ensure(mux.read(byte) == 1 && byte[0] == 99 && !mux.read(byte), "inbound reset leaked");
    ensure(opened == 4 && calls == 3, "incorrect mplex reset handling");
    s.check({0, 1, '0', 5, 0, 13, 0, 29, 0});
}

void inbound_bounds() {
    Script s;
    usize opened = 0;
    Mplex mux(s.transport(), [&] {
        ++opened;
        return [](View bytes, bool eof) -> InboundReply {
            ensure(bytes.empty() && eof, "unexpected callback");
            return {{7}, true};
        };
    });
    mux.open();
    for (u8 i = 0; i < 9; ++i)
        s.input.insert(s.input.end(), {u8(i * 8), 0});
    // Refuse the ninth concurrent peer request, then reuse capacity after
    // the peer resets ID 0. A new ID must get a fresh decoder.
    s.input.insert(s.input.end(), {6, 0, 72, 0, 76, 0, 3, 0});
    Bytes<1> byte;
    ensure(!mux.read(byte) && opened == 9, "inbound mplex concurrency limit");
    s.check({0, 1, '0', 69, 0, 73, 1, 7, 75, 0});

    Script large;
    usize calls = 0;
    Mplex bounded(large.transport(), [&] {
        return [&](View data, bool eof) -> InboundReply {
            ensure(!eof && !data.empty(), "unexpected over-limit callback");
            ++calls;
            if (data[0] == 1)
                return {Buffer(65537, 9), true};
            if (data[0] == 2)
                return {Buffer(4077, 5), true};
            ensure(data.size() == 65536, "wrong exact-limit input");
            return {};
        };
    });
    bounded.open();
    large.input = {0, 0, 2};
    varint(large.input, 65536);
    large.input.resize(large.input.size() + 65536);
    large.input.insert(large.input.end(), {2, 1, 0, 4, 0,      // too many bytes across fragments
                                           8, 0, 10, 1, 1,     // oversized response
                                           16, 0, 18, 1, 2,    // reply spanning two frames
                                           1, 1, 88, 3, 0});
    ensure(bounded.read(byte) == 1 && byte[0] == 88 && !bounded.read(byte) && calls == 3,
           "incorrect inbound mplex byte limit");
    Buffer expected{0, 1, '0', 5, 0, 13, 0, 17};
    varint(expected, 4076);
    expected.insert(expected.end(), 4076, 5);
    expected.insert(expected.end(), {17, 1, 5, 19, 0});
    large.check(expected);
}

void subscription() {
    Script s;
    usize opened = 0, streamed = 0, control = 0, ends = 0;
    Mplex mux(s.transport(), [&] {
        return [&, id = ++opened](View bytes, bool eof) -> InboundReply {
            ensure(bytes.size() <= 8192, "oversize mplex subscription fragment");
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
    s.input = {0, 0, 8, 0}; // peer stream zero and a separate control stream
    mux.pump_inbound();
    ensure(s.cursor == 2 && opened == 1, "overread mplex frame");
    mux.pump_inbound();
    // The first frame coalesces negotiation and data. The streamed data
    // exceeds the ordinary session cap, while control keeps its own limit.
    for (unsigned i = 0; i < 3; ++i) {
        s.input.push_back(2);
        varint(s.input, 1 << 20);
        s.input.resize(s.input.size() + (1 << 20), 9);
        mux.pump_inbound();
    }
    s.input.push_back(10);
    varint(s.input, 65537);
    s.input.resize(s.input.size() + 65537);
    mux.pump_inbound();
    s.input.insert(s.input.end(), {4, 0});
    mux.pump_inbound();
    ensure(streamed == (3 << 20) && control == 65536 && ends == 1,
           "wrong mplex subscription delivery");
    s.check({0, 1, '0', 13, 0, 3, 0});
}

void subscription_half_close() {
    Script s;
    Buffer received;
    Mplex mux(s.transport(), [&] {
        return [&](View bytes, bool eof) -> InboundReply {
            received.insert(received.end(), bytes.begin(), bytes.end());
            return {{}, eof, false, {}, true};
        };
    }, true);
    mux.open();
    s.input = {1, 1, 7, 3, 0,       // negotiation, then peer closes its write half
               0, 0, 2, 1, 8,       // reverse stream 0 and its first message
               2, 1, 10, 4, 0};     // publication and end of reverse stream
    Bytes<1> answer;
    mux.read_exact(answer);
    ensure(answer[0] == 7, "lost mplex negotiation bytes");
    mux.pump_inbound();
    ensure(!mux.read(answer), "expected mplex half-close");
    mux.pump_inbound();
    mux.pump_inbound();
    mux.write(Bytes<1>{9});
    mux.pump_inbound();
    mux.pump_inbound();
    ensure(received == Buffer{8, 10}, "mplex half-close interrupted reverse stream");
    s.check({0, 1, '0', 2, 1, 9, 3, 0});
}

void subscription_limits() {
    auto receive = [] {
        return [](View, bool eof) -> InboundReply { return {{}, eof, false, {}, true}; };
    };
    Script s;
    Mplex mux(s.transport(), receive, true);
    mux.open();
    s.input = {0, 0};
    mux.pump_inbound();
    for (unsigned i = 0; i < 16; ++i) {
        s.input = {2, 0x80, 0x80, 0x40};
        s.cursor = 0;
        s.input.resize(s.input.size() + (1 << 20));
        mux.pump_inbound();
        s.check({0, 1, '0'});
    }
    s.input.insert(s.input.end(), {2, 1});
    rejects([&] { mux.pump_inbound(); }, "streaming byte limit");
    for (bool duplicate : {false, true}) {
        Script p;
        Mplex receiver(p.transport(), receive, duplicate);
        receiver.open();
        p.input = {0, 0, 2, 1, 42};
        receiver.pump_inbound();
        if (duplicate) {
            receiver.pump_inbound();
            p.input.insert(p.input.end(), {8, 0, 10, 1, 42});
            receiver.pump_inbound();
        }
        rejects([&] { receiver.pump_inbound(); }, "unexpected inbound streaming");
    }
    for (unsigned fault = 0; fault < 7; ++fault) {
        Script p;
        Mplex receiver(p.transport(), receive, true);
        receiver.open();
        receiver.close_write();
        p.input = {3, 0, 5, 0}; // close, then late reset for the status stream
        Bytes<1> byte;
        ensure(!receiver.read(byte), "unexpected mplex reply");
        receiver.open();
        receiver.pump_inbound();
        p.input.insert(p.input.end(), {9, u8(fault == 3 ? 2 : 1), 1});
        if (fault == 3)
            p.input.push_back(9); // trailing byte in the negotiation frame
        receiver.read_exact(byte);
        if (fault == 0)
            p.input.insert(p.input.end(), {9, 1, 42});
        if (fault == 1 || fault == 4 || fault == 6) {
            p.input.insert(p.input.end(), {11, 0});
            ensure(!receiver.read(byte), "unexpected mplex data before close");
        }
        if (fault == 1)
            p.input.insert(p.input.end(), {11, 0}); // duplicate half-close
        if (fault == 2 || fault == 6)
            p.input.insert(p.input.end(), {13, 0});
        if (fault == 4)
            p.input.insert(p.input.end(), {9, 1, 42});
        if (fault == 5) {
            p.input.insert(p.input.end(), {0, 0, 2, 1, 9, 6, 0});
            receiver.pump_inbound();
            receiver.pump_inbound();
        }
        const auto error = fault == 2 || fault == 5 || fault == 6 ? "reset" : "subscription";
        rejects([&] { receiver.pump_inbound(); }, error);
        rejects([&] { receiver.open(); }, "failed mplex session");
    }
}

void reuse() {
    Script s;
    Mplex mux(s.transport());
    Buffer expected;
    for (u64 id = 0; id <= 17; ++id) {
        mux.open();
        mux.close_write();
        auto name = std::to_string(id);
        varint(expected, 8 * id);
        varint(expected, name.size());
        expected.insert(expected.end(), name.begin(), name.end());
        varint(expected, 8 * id + 4);
        expected.push_back(0);
        varint(s.input, 8 * id + 1);
        s.input.insert(s.input.end(), {1, u8(id)});
        varint(s.input, 8 * id + 3);
        s.input.push_back(0);
        Bytes<1> reply;
        ensure(mux.read(reply) == 1 && reply[0] == id && !mux.read(reply), "wrong stream on reuse");
    }
    s.check(expected);
    mux.open();
    s.input.insert(s.input.end(), {1, 1, 99}); // data on already closed stream 0
    Bytes<1> byte;
    rejects([&] { mux.read(byte); }, "wrong mplex stream");
}

void maximum_id() {
    Script s;
    Mplex mux(s.transport());
    mux.open();
    // A full nine-byte multiformats varint holds a 60-bit ID and three tag bits.
    constexpr u64 id = (u64(1) << 60) - 1;
    varint(s.input, id * 8);
    s.input.insert(s.input.end(), {0, 3, 0});
    Bytes<1> byte;
    ensure(!mux.read(byte), "maximum inbound ID affected active stream");
    Buffer expected{0, 1, '0'};
    varint(expected, id * 8 + 5);
    expected.push_back(0);
    s.check(expected);
}

void large_frames() {
    Script s;
    Mplex mux(s.transport());
    constexpr usize limit = 1 << 20;
    Buffer message(limit + 3);
    for (usize i = 0; i < message.size(); ++i)
        message[i] = u8(i * 29 + i / 197);
    mux.open();
    mux.write(message);
    mux.close_write();
    Buffer expected{0, 1, '0'};
    for (usize start = 0; start < message.size(); start += 4076) {
        auto n = std::min<usize>(message.size() - start, 4076);
        expected.push_back(2);
        varint(expected, n);
        expected.insert(expected.end(), message.begin() + start, message.begin() + start + n);
    }
    expected.insert(expected.end(), {4, 0});
    s.check(expected);
    s.input = {1, 0x80, 0x80, 0x40}; // exactly 1 MiB
    s.input.insert(s.input.end(), message.begin(), message.begin() + limit);
    s.input.insert(s.input.end(), {1, 3});
    s.input.insert(s.input.end(), message.end() - 3, message.end());
    s.input.insert(s.input.end(), {3, 0});
    Buffer output(message.size());
    mux.read_exact(std::span(output).first(1));
    ensure(s.cursor == 5, "eager mplex body allocation or read");
    mux.read_exact(std::span(output).subspan(1));
    ensure(output == message && !mux.read(output), "fragmented mplex message");
    s.check(expected);
}

void goodbye() {
    for (bool closed : {false, true}) {
        Script s;
        Mplex mux(s.transport(), [&] {
            return [&](View, bool eof) -> InboundReply {
                ensure(eof, "expected Goodbye FIN");
                s.fail_writes = closed;
                return {{7}, true, false, "peer Goodbye (reason 3)"};
            };
        });
        mux.open();
        s.input = {0, 0, 4, 0};
        Bytes<1> one;
        rejects([&] { mux.read(one); }, closed ? "reason 3) during reply" : "peer Goodbye (reason 3)");
        rejects([&] { mux.open(); }, "failed mplex session");
        Buffer expected{0, 1, '0'};
        if (!closed)
            expected.insert(expected.end(), {1, 1, 7, 3, 0});
        s.check(expected);
    }
}

void failures() {
    auto bad = [](Buffer input, std::string_view reason) {
        Script s;
        s.input = std::move(input);
        Mplex mux(s.transport());
        mux.open();
        Bytes<2> reply;
        rejects([&] { mux.read_exact(reply); }, reason);
        rejects([&] { mux.open(); }, "failed mplex session");
    };
    bad({0x81}, "transport truncated");
    bad({1, 0x80}, "transport truncated");
    bad({1, 2, 7}, "transport truncated");
    bad({0, 4, 7}, "transport truncated");
    bad({1, 1, 7, 3, 0}, "truncated mplex stream");
    bad({0x81, 0, 0}, "nonminimal");
    bad({1, 0x80, 0}, "nonminimal");
    bad(Buffer(9, 0x80), "varint overflow");
    bad({1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80}, "varint overflow");
    bad({1, 0x81, 0x80, 0x40}, "oversized");
    bad({0, 0x81, 0x80, 0x40}, "oversized");
    bad({7, 0}, "invalid mplex tag");
    bad({3, 1, 0}, "control length");
    bad({5, 0}, "stream reset");
    bad({9, 0}, "wrong mplex stream");
    bad({11, 0}, "wrong mplex stream");
    bad({2, 2, 7, 8}, "unknown inbound");
    bad({0, 0, 0, 0}, "duplicate inbound");
    Buffer inbound;
    for (u64 id = 0; id < 65; ++id) {
        varint(inbound, id * 8);
        inbound.push_back(0);
    }
    bad(std::move(inbound), "too many inbound");
    Buffer idle;
    for (unsigned i = 0; i < 256; ++i)
        idle.insert(idle.end(), {1, 0});
    bad(std::move(idle), "control frames");
    Buffer discarded{0, 0};
    for (unsigned i = 0; i < 2; ++i) {
        discarded.insert(discarded.end(), {2, 0x80, 0x80, 0x40});
        discarded.resize(discarded.size() + (1 << 20));
    }
    discarded.insert(discarded.end(), {2, 1});
    bad(std::move(discarded), "discard limit");
    Script s;
    Mplex mux(s.transport());
    s.fail_writes = true;
    rejects([&] { mux.open(); }, "transport write failed");
    rejects([&] { mux.open(); }, "failed mplex session");
}
} // namespace

int main() {
    try {
        directions();
        goodbye();
        interleaved();
        inbound_resets();
        inbound_bounds();
        subscription();
        subscription_half_close();
        subscription_limits();
        reuse();
        maximum_id();
        large_frames();
        failures();
        std::cout << "Mplex inbound requests, stream reuse, fragmentation, resets and bounds checked\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
