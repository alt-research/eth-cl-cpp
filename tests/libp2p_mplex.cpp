// SPDX-License-Identifier: GPL-3.0-only
#include "../src/libp2p_mplex.hpp"
#include <iostream>

using namespace cl;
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
        reuse();
        maximum_id();
        large_frames();
        failures();
        std::cout << "Mplex stream direction, reuse, fragmentation, resets and bounds checked\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
