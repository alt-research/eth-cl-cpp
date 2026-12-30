// SPDX-License-Identifier: GPL-3.0-only
#include "../src/discovery_messages.hpp"
#include "cl/enr.hpp"
#include "cl/io.hpp"
#include <iostream>
#include <numeric>

using namespace cl;
namespace {
namespace wire = cl::discovery;
constexpr Bytes<1> one{1};
constexpr std::array<u16, 1> self{0}, farthest{256};

void rejects(auto test, std::string_view expected = {}) {
    try {
        test();
    } catch (const Invalid &error) {
        ensure(std::string_view(error.what()).find(expected) != std::string_view::npos,
               "unexpected discovery message rejection");
        return;
    }
    throw Invalid("accepted malformed discovery message");
}

void requests() {
    // devp2p discovery/discv5/discv5-wire-test-vectors.md, message-pt and
    // the ordinary PING's four-byte request ID. IDs are not integers.
    ensure(wire::ping(one, 1) == unhex("01c20101"), "published PING plaintext");
    ensure(wire::ping(Bytes<4>{0, 0, 0, 1}, 2) == unhex("01c6840000000102"), "padded request ID");
    ensure(wire::ping({}, 0) == unhex("01c28080") && wire::ping(Bytes<1>{0}, 0) == unhex("01c20080"),
           "empty and zero IDs");
    ensure(wire::ping(Bytes<8>{}, UINT64_MAX) == unhex("01d288000000000000000088ffffffffffffffff"),
           "maximum PING sequence");
    rejects([] { wire::ping(Bytes<9>{}, 1); });
    // Lodestar src/discv5/wire/message_test.zig reference bytes from
    // nim-eth, @chainsafe/discv5 and sigp/discv5.
    ensure(wire::findnode(one, std::array<u16, 1>{250}) == unhex("03c401c281fa") &&
               wire::findnode(one, farthest) == unhex("03c501c3820100") &&
               wire::findnode(one, std::array<u16, 2>{256, 255}) == unhex("03c701c582010081ff") &&
               wire::findnode(one, std::array<u16, 3>{0, 1, 256}) == unhex("03c701c58001820100"),
           "FINDNODE encoding");
    std::array<u16, 257> every{};
    std::iota(every.begin(), every.end(), 0);
    auto long_list = wire::findnode(one, every);
    auto prefix = unhex("03f9018701f9018380");
    ensure(long_list.size() == 395 && std::equal(prefix.begin(), prefix.end(), long_list.begin()),
           "long FINDNODE lists");
    rejects([] { wire::findnode(Bytes<9>{}, self); });
    rejects([] { wire::findnode(one, {}); });
    rejects([] { wire::findnode(one, std::array<u16, 2>{1, 1}); });
    rejects([] { wire::findnode(one, std::array<u16, 1>{257}); });
    rejects([] { wire::findnode(one, std::array<u16, 258>{}); });
}

void pongs() {
    for (auto hex : {"02ca0101847f000001821388", "02c90101847f00000181ff",
                     "02d6010190aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa821388"})
        ensure(wire::read_pong(unhex(hex), one) == 1, "reference PONG");
    ensure(wire::read_pong(unhex("02c88080847f00000180"), {}) == 0, "zero PONG fields");
    ensure(wire::read_pong(unhex("02d20188ffffffffffffffff847f00000182ffff"), one) == UINT64_MAX,
           "maximum PONG fields");
    for (auto hex : {
             "",                               // missing message
             "01ca0101847f000001821388",       // wrong type
             "02ca0101847f0000018213",         // truncated list
             "02ca0101847f00000182138880",     // trailing data
             "02cb0101847f00000182138880",     // trailing field
             "02ca0201847f000001821388",       // wrong request ID
             "02cb810101847f000001821388",     // noncanonical ID
             "02ca0100847f000001821388",       // integer zero encoded as a byte
             "02cc01820001847f000001821388",   // integer leading zero
             "02cb0101857f00000100821388",     // five-byte address
             "02cb0101847f00000183010000",     // port 65536
             "02ca0101847f000001820001",       // port leading zero
             "02f80a0101847f000001821388",     // long form for short list
             "02f9000a0101847f000001821388",   // padded length
             "02d30189ffffffffffffffffff847f00000182ffff", // 72-bit sequence
         })
        rejects([&] { wire::read_pong(unhex(hex), one); });
    rejects([] { wire::read_pong(unhex("02ca0101847f000001821388"), Bytes<9>{}); });
}

void distances() {
    const Root zero{};
    ensure(wire::distance(zero, zero) == 0, "self distance");
    for (usize bit = 0; bit < 256; ++bit) {
        Root id{};
        id[31 - bit / 8] = u8(1u << (bit % 8));
        id.back() |= 1;
        ensure(wire::distance(zero, id) == bit + 1 && wire::distance(id, zero) == bit + 1,
               "big-endian discovery distance");
    }
}

void nodes() {
    // Lodestar message_test.zig "NODES carries two reference ENRs byte for
    // byte". These are public signed records, not RLP-wrapped byte strings.
    auto raw = unhex(
        "04f8f20101f8ee"
        "f875b8401ce2991c64993d7c84c29a00bdc871917551c7d330fca2dd0d69c706596dc655"
        "448f030b98a77d4001fd46ae0112ce26d613c5a6a02a81a6223cd0c4edaa5328"
        "0182696482763489736563703235366b31a103ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f3258cd3138"
        "f875b840d7f1c39e376297f81d7297758c64cb37dcc5c3beea9f57f7ce9695d7d5a67553"
        "417d719539d6ae4b445946de4d99e680eb8063f29485b555d45b7df16a185013"
        "0182696482763489736563703235366b31a1030e2cb74241c0c4fc8e8166f1a79a05d5b0dd95813a74b094529f317d5c39d235");
    std::vector<std::string> expected{
        "enr:-HW4QBzimRxkmT18hMKaAL3IcZF1UcfTMPyi3Q1pxwZZbcZVRI8DC5infUAB_UauARLOJtYTxaag"
        "KoGmIjzQxO2qUygBgmlkgnY0iXNlY3AyNTZrMaEDymNMrg1JrLQB2KTGtv6MVbcNEVv0AHacwUAPMljNMTg",
        "enr:-HW4QNfxw543Ypf4HXKXdYxkyzfcxcO-6p9X986WldfVpnVTQX1xlTnWrktEWUbeTZnmgOuAY_KU"
        "hbVV1Ft98WoYUBMBgmlkgnY0iXNlY3AyNTZrMaEDDiy3QkHAxPyOgWbxp5oF1bDdlYE6dLCUUp8xfVw50jU"};
    auto first = Enr::parse(expected[0]).node_id;
    auto second = Enr::parse(expected[1]).node_id;
    ensure(hex(first) == "0xa448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7" &&
               hex(second) == "0x885bba8dfeddd49855459df852ad5b63d13a3fae593f3f9fa7e317fd43651409" &&
               wire::distance(first, second) == 254,
           "reference ENR node IDs");
    auto reply = wire::read_nodes(raw, one, first, std::array<u16, 2>{254, 0});
    auto matches = [&](const wire::Nodes &batch) {
        return batch.total == 1 && batch.records.size() == expected.size() &&
               batch.records[0].text == expected[0] && batch.records[0].enr.node_id == first &&
               batch.records[1].text == expected[1] && batch.records[1].enr.node_id == second;
    };
    ensure(matches(reply), "reference NODES");
    ensure(matches(wire::read_nodes(raw, one, {}, farthest)), "same-distance NODES");
    rejects([&] { wire::read_nodes(raw, one, first, self); }, "unrequested");
    rejects([&] { wire::read_nodes(raw, {}, first, farthest); }, "request ID");
    rejects([&] { wire::read_nodes(raw, one, {}, std::array<u16, 1>{257}); });
    auto single = unhex("04f87b0105f877");
    single.insert(single.end(), raw.begin() + 7, raw.begin() + 126);
    auto own = wire::read_nodes(single, one, first, self);
    ensure(own.total == 5 && own.records.size() == 1 && own.records.front().text == expected.front(),
           "distance zero should name the responder");
    rejects([&] { wire::read_nodes(single, one, second, self); }, "unrequested");
    auto multipart = single;
    for (u8 total : {6, 16, 17}) {
        multipart[4] = total;
        auto part = wire::read_nodes(multipart, one, first, std::array<u16, 2>{0, 256});
        ensure(part.total == total && part.records.size() == 1, "valid multipart response count");
    }
    rejects([&] { wire::read_nodes(multipart, one, {}, farthest); }, "response total");
    multipart[4] = 18;
    rejects([&] { wire::read_nodes(multipart, one, first, self); }, "response total");
    auto invalid = raw;
    invalid[130] ^= 1; // second record's signature
    rejects([&] { wire::read_nodes(invalid, one, {}, farthest); }, "signature");
    std::copy_n(raw.begin() + 7, 119, invalid.begin() + 126);
    rejects([&] { wire::read_nodes(invalid, one, {}, farthest); }, "duplicate");
    ensure(wire::read_nodes(unhex("04c30101c0"), one, first, self).records.empty(), "empty NODES");
    for (auto hex : {"04c30180c0", "04c30106c0", "04c30100c0", "04c4018101c0", "04c3010180",
                     "04c40101c180", "04c40101c0c0", "04c30101c080", "04c40101c1c0",
                     "04c30101f8", "04fdffffffffffff"})
        rejects([&] { wire::read_nodes(unhex(hex), one, first, self); });
    Buffer excess{4, 0xd4, 1, 1, 0xd1};
    excess.insert(excess.end(), 17, 0xc0);
    rejects([&] { wire::read_nodes(excess, one, first, self); }, "too many");
    rejects([&] { wire::read_nodes(Buffer(1194, 4), one, first, self); }, "size");
}

void large_record() {
    // sigp/discv5 test_large_enr_hex_data, also in Lodestar wire/message_test.zig.
    auto raw = unhex(
        "04f9012b88000000000000000001f9011ef9011bb840f986dbbaaf794e76c2dcd945e01686a6566409b4"
        "cf6ab2690fcdd347e958d35c2846bf61a001486623b6c805525e73a534212d313021c29b02bd0d85e799b8b9"
        "820162876174746e657473880080010000000000836367630986636c69656e74d18a4c69676874686f757365"
        "85372e312e30846574683290ce852d7070202361ffffffffffffffff8269648276348269708492be185a"
        "83697036902a03b0c0000200f000000000ca96f001836e666484ce852d708471756963822329857175696336"
        "82232989736563703235366b31a102463c7e28da88f61941e66ae44dd6d38a27f107ca2106158746b7d7f47"
        "eb765278873796e636e6574730f837463708223288474637036822328837564708223288475647036822328");
    auto remote = Enr::read(View(raw).last(286));
    auto nodes = wire::read_nodes(raw, Bytes<8>{}, remote.node_id, self);
    ensure(nodes.total == 1 && nodes.records.size() == 1, "Lighthouse long NODES response");
    auto record = Enr::parse(nodes.records.front().text);
    ensure(record.sequence == 354 && record.node_id == remote.node_id && record.custody_group_count == 9 &&
               record.ip && record.ip6,
           "long ENR round trip");
}
} // namespace

int main() {
    try {
        requests();
        pongs();
        distances();
        nodes();
        large_record();
        std::cout << "Discovery v5.1 plaintext, signed NODES, PONG and all XOR distances checked\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
