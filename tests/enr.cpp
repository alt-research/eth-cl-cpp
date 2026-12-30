// SPDX-License-Identifier: GPL-3.0-only
#include "cl/enr.hpp"
#include "cl/io.hpp"
#include "cl/light.hpp"
#include <iostream>

using namespace cl;
namespace {
// Public signed records only. Source revision and upstream tests in docs/ENR.md.
constexpr std::string_view example =
    "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOo"
    "nrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPK"
    "Y0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8";
constexpr std::string_view tcp =
    "enr:-LK4QDiPGwNomqUqNDaM3iHYvtdX7M5qngson6Qb2xGIg1LwC8-Nic0aQwO0rVbJt5xp32sRE3S1YqvVrWO7OgVNv0kB"
    "h2F0dG5ldHOIAAAAAAAAAACEZXRoMpA7CIeVAAAgCf__________gmlkgnY0gmlwhBKNA4qJc2VjcDI1NmsxoQKbBS4ROQ_s"
    "ldJm5tMgi36qm5I5exKJFb4C8dDVS_otAoN0Y3CCIyiDdWRwgiMo";
constexpr std::string_view udp =
    "enr:-Ku4QCFQW96tEDYPjtaueW3WIh1CB0cJnvw_ibx5qIFZGqfLLj-QajMX6XwVs2d4offuspwgH3NkIMpWtCjCytVdlywG"
    "h2F0dG5ldHOIEAIAAgABAUyEZXRoMpCi7FS9AQAAAAAiAQAAAAAAgmlkgnY0gmlwhFA4VK6Jc2VjcDI1NmsxoQNGH1sJJS86"
    "-0x9T7qQewz9Wn9zlp6bYxqqrR38JQ49yIN1ZHCCIyg";
constexpr std::string_view quic =
    "enr:-MS4QEyTlybz9KMHKN7pXHOvlD8Q1muUXN7mbeUCPjSyKOEYScKDpmkaxxuE8DOC-YlCIqweCQpEw8uLG4s4z0huDAEU"
    "h2F0dG5ldHOIAAAAAAAGAACEZXRoMpBprg6ZBQFwAP__________gmlkgnY0gmlwhIjzqrKEcXVpY4IjKYlzZWNwMjU2azGh"
    "A-tFvPZaDfibme3y3o9xderqssFhY1Pnjw6AwqwreQz7iHN5bmNuZXRzAIN0Y3CCIyiDdWRwgiMo";

void signed_records() {
    auto eip = Enr::parse(example);
    ensure(eip.sequence == 1 && eip.ip == Bytes<4>{127, 0, 0, 1} && eip.udp == 30303 &&
               hex(eip.node_id) == "0xa448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7",
           "EIP-778 identity or endpoint mismatch");
    ensure(!eip.eth2 && eip.multiaddrs().empty() &&
               enr_match(eip, Spec{}, 0, {}) == EnrMatch::Incompatible,
           "generic discovery record accepted as a CL peer");
    auto node = Enr::parse(tcp);
    auto addresses = node.multiaddrs();
    ensure(node.eth2 && node.eth2->next_epoch == FAR_FUTURE && node.attnets == Bytes<8>{} &&
               addresses.size() == 1 &&
               addresses.front() ==
                   "/ip4/18.141.3.138/tcp/9000/p2p/16Uiu2HAm5rokhpCBU7yBJHhMKXZ1xSVWwUcPMrzGKvU5Y7iBkmuK",
           "Lodestar libp2p address mismatch");
    auto discovery = Enr::parse(udp);
    ensure(discovery.eth2 && discovery.eth2->next_epoch == 74240 && discovery.udp == 9000 &&
               discovery.multiaddrs().empty(),
           "discovery port used for libp2p or wrong fork epoch");
    auto both = Enr::parse(quic);
    auto addrs = both.multiaddrs();
    ensure(both.sequence == 20 && both.udp == 9000 && both.quic == 9001 && addrs.size() == 2 &&
               addrs[0] == "/ip4/136.243.170.178/tcp/9000/p2p/" + both.peer_id() &&
               addrs[1] == "/ip4/136.243.170.178/udp/9001/quic-v1/p2p/" + both.peer_id(),
           "wrong TCP/QUIC addresses");
}

void rejects(auto action, std::string_view reason) {
    try {
        action();
    } catch (const Invalid &e) {
        ensure(std::string_view(e.what()).find(reason) != std::string_view::npos, "wrong ENR error");
        return;
    }
    throw Invalid("accepted malformed ENR");
}
void malformed() {
    std::string changed(example);
    changed.back() = '4'; // 30302 instead of 30303, valid framing and public key.
    rejects([&] { Enr::parse(changed); }, "signature");
    changed.back() = '9'; // Same record bytes, nonzero unused bits.
    rejects([&] { Enr::parse(changed); }, "base64 tail");
    rejects([&] { Enr::parse(std::string(example) + "="); }, "base64");
    rejects([] { Enr::parse("enr:" + std::string(401, 'a')); }, "text");
    rejects([] { Enr::read(Buffer(301)); }, "oversized");
    rejects([] { Enr::read(Bytes<2>{0xc0, 0}); }, "trailing");
    rejects([] { Enr::read(Bytes<2>{0xf8, 1}); }, "noncanonical");
    // Isolate RLP errors before the signature stage.
    auto invalid = [](Buffer fields, const char *reason) {
        Buffer list{0xf8, u8(66 + fields.size()), 0xb8, 64};
        list.resize(68);
        append(list, fields);
        rejects([&] { Enr::read(list); }, reason);
    };
    invalid({0}, "integer");
    invalid({0x81, 1}, "noncanonical");
    invalid({1, 'a'}, "missing");
    invalid({1, 'a', 'b', 'a', 'c'}, "duplicate");
    invalid({1, 'b', 'c', 'a', 'd'}, "unordered");
    invalid({1, 0x83, 'c', 'g', 'c', 0x82, 0, 4}, "integer");
    invalid({1, 0x83, 'n', 'f', 'd', 0x80}, "length");
    invalid({1, 0x84, 'e', 't', 'h', '2', 0x80}, "fork ID");
    invalid({1, 0x83, 't', 'c', 'p', 0x80}, "port");
    invalid({1, 'x', 0xc2, 0x81, 0x01}, "noncanonical");
}

void schedule() {
    // Exercise policy independently of signature verification. Fulu BPO
    // boundaries change the digest while retaining the same fork version.
    Spec s;
    Root genesis{42};
    auto now = s.start_of(Fork::Fulu);
    auto next = s.blob_schedule.front().first;
    auto version = s.version(Fork::Fulu);
    Enr candidate;
    candidate.eth2 = EnrForkId{fork_digest(s, now, genesis), version, next};
    ensure(enr_match(candidate, s, now, genesis) == EnrMatch::Current, "missing nfd policy");
    candidate.next_fork_digest = fork_digest(s, next, genesis);
    ensure(enr_match(candidate, s, now, genesis) == EnrMatch::CurrentAndNext, "BPO schedule mismatch");
    candidate.next_fork_digest->front() ^= 1;
    ensure(enr_match(candidate, s, now, genesis) == EnrMatch::Current, "early disconnection on nfd");
    ensure(enr_match(candidate, s, next, genesis) == EnrMatch::Incompatible, "stale BPO digest");
    ensure(enr_match(candidate, s, now, Root{1}) == EnrMatch::Incompatible, "wrong genesis");
}
} // namespace

int main() {
    try {
        signed_records();
        malformed();
        schedule();
        std::cout << "Verified 4 signed ENRs, discovery identity, libp2p addresses and BPO policy\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
