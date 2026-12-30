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
               !node.syncnets && !node.custody_group_count && !node.next_fork_digest &&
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
    ensure(both.sequence == 20 && both.udp == 9000 && both.quic == 9001 && both.syncnets == 0 &&
               addrs.size() == 2 &&
               addrs[0] == "/ip4/136.243.170.178/tcp/9000/p2p/" + both.peer_id() &&
               addrs[1] == "/ip4/136.243.170.178/udp/9001/quic-v1/p2p/" + both.peer_id(),
           "wrong TCP/QUIC addresses");
    auto udp4 = "/ip4/136.243.170.178/udp/9000/p2p/" + both.peer_id();
    ensure(both.discovery_addresses() == std::vector{udp4}, "QUIC leaked into discovery");
    // Synthetic dual-stack routing after testing the signed IPv4 fixture.
    both.ip6 = Bytes<16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    auto udp6 = "/ip6/2001:db8::1/udp/9000/p2p/" + both.peer_id();
    ensure(both.discovery_addresses() == std::vector{udp4, udp6}, "lost common discovery port");
    both.udp6 = 30303;
    udp6 = "/ip6/2001:db8::1/udp/30303/p2p/" + both.peer_id();
    ensure(both.discovery_addresses() == std::vector{udp4, udp6}, "ignored IPv6 discovery port");
    both.udp = 0;
    ensure(both.discovery_addresses() == std::vector{udp6}, "IPv6 port applied to IPv4");
    both.udp6 = 0;
    ensure(both.discovery_addresses().empty(), "fabricated discovery port");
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

void discovery_policy() {
    // Synthetic metadata scenarios, separate from the signed reader controls.
    Spec s;
    s.epochs.fill(FAR_FUTURE);
    s.epochs[0] = 0;
    s.blob_schedule.clear();
    Root genesis{7};
    Enr peer;
    peer.eth2 = EnrForkId{fork_digest(s, 0, genesis), s.version(Fork::Phase0), FAR_FUTURE};
    peer.next_fork_digest = Bytes<4>{1};
    ensure(enr_match(peer, s, 0, genesis) == EnrMatch::CurrentAndNext &&
               enr_metadata_valid(peer, s, 0) && !enr_custody_eligible(peer, s, 0, genesis),
           "unscheduled Fulu changed Phase 0 discovery");
    for (auto fork : FORKS)
        if (fork != Fork::Phase0 && fork <= Fork::Fulu)
            s.epochs[usize(fork)] = 10;
    peer.eth2->next_epoch = 10;
    peer.eth2->next_version = s.version(Fork::Fulu);
    peer.next_fork_digest = fork_digest(s, 10, genesis);
    ensure(enr_match(peer, s, 9, genesis) == EnrMatch::CurrentAndNext &&
               !enr_metadata_valid(peer, s, 9),
           "missing cgc before scheduled Fulu");
    peer.custody_group_count = s.custody_requirement;
    ensure(enr_metadata_valid(peer, s, 9) && !enr_custody_eligible(peer, s, 9, genesis),
           "premature custody eligibility");
    peer.next_fork_digest.reset();
    ensure(!enr_metadata_valid(peer, s, 9) && enr_match(peer, s, 9, genesis) == EnrMatch::Current,
           "missing scheduled nfd");
    peer.eth2 = EnrForkId{fork_digest(s, 10, genesis), s.version(Fork::Fulu), FAR_FUTURE};
    peer.next_fork_digest = Bytes<4>{};
    ensure(enr_match(peer, s, 10, genesis) == EnrMatch::CurrentAndNext &&
               enr_custody_eligible(peer, s, 10, genesis) &&
               !enr_custody_eligible(peer, s, 10, Root{8}),
           "terminal fork or custody network mismatch");
    peer.next_fork_digest = Bytes<4>{1};
    ensure(enr_match(peer, s, 10, genesis) == EnrMatch::Current &&
               enr_custody_eligible(peer, s, 10, genesis),
           "future disagreement blocked current custody");
    s.custody_requirement = 2;
    s.number_of_custody_groups = 16;
    for (u64 count : {0, 1, 2, 16, 17}) {
        peer.custody_group_count = count;
        ensure(enr_custody_eligible(peer, s, 10, genesis) == (count == 2 || count == 16),
               "wrong network-specific custody bounds");
    }
    peer.custody_group_count = 2;
    for (auto fork : FORKS)
        if (fork > Fork::Fulu)
            s.epochs[usize(fork)] = 20;
    peer.eth2 = EnrForkId{fork_digest(s, 20, genesis), s.version(Fork::Izar), FAR_FUTURE};
    peer.next_fork_digest = Bytes<4>{};
    ensure(!enr_metadata_valid(peer, s, 20), "Izar requires attestation subnet 0");
    peer.attnets[0] = 1;
    peer.syncnets = 0;
    ensure(!enr_metadata_valid(peer, s, 20) && !enr_custody_eligible(peer, s, 20, genesis),
           "Izar retained zero syncnets");
    ensure(enr_explicit_custody_hint(peer, s, 20, genesis) &&
               !enr_explicit_custody_hint(peer, s, 20, Root{8}),
           "explicit Izar column hint or fork mismatch");
    peer.custody_group_count = 17;
    ensure(!enr_explicit_custody_hint(peer, s, 20, genesis), "out-of-range column hint");
    peer.custody_group_count = 2;
    peer.syncnets = 1;
    ensure(!enr_explicit_custody_hint(peer, s, 20, genesis), "explicit nonzero Izar syncnets");
    peer.syncnets.reset();
    ensure(enr_custody_eligible(peer, s, 20, genesis), "valid Izar custody rejected");
    peer.attnets[7] = 1;
    ensure(!enr_metadata_valid(peer, s, 20) && !enr_explicit_custody_hint(peer, s, 20, genesis),
           "Izar extra subnet");
}
} // namespace

int main() {
    try {
        signed_records();
        malformed();
        schedule();
        discovery_policy();
        std::cout << "Verified 4 signed ENRs, discovery identity, libp2p addresses and BPO policy\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
