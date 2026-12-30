// SPDX-License-Identifier: GPL-3.0-only
#include "cl/peer_directory.hpp"
#include "cl/io.hpp"
#include "cl/light.hpp"
#include <iostream>

namespace cl {
// Change only a test directory's stored state to exercise unavailable
// signed sequence transitions and future fork schedules. All inputs to
// add() below still pass through the production ENR verifier.
struct PeerDirectoryFixture {
    static Enr &stored(PeerDirectory &directory, const Root &id) {
        return directory.peers.at(id).enr;
    }
};
} // namespace cl

using namespace cl;
namespace {
// EIP-778 and Lodestar's execution-layer list extension fixture use the
// same public identity and sequence with different signed transport records.
constexpr std::string_view discovery =
    "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOo"
    "nrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPK"
    "Y0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8";
constexpr std::string_view conflicting =
    "enr:-JC4QBF-k6ezIoeB4BTMx9sLpFmcTZT4nBGUZLJ0JeYlT_rtfpVIa02sdfJwjUcXCb1h_HwGUtgPwwz2cbJiyAP4wT4B"
    "g2V0aMfGhHpznvGAgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN0"
    "Y3CCdl8";
constexpr std::string_view tcp =
    "enr:-LK4QDiPGwNomqUqNDaM3iHYvtdX7M5qngson6Qb2xGIg1LwC8-Nic0aQwO0rVbJt5xp32sRE3S1YqvVrWO7OgVNv0kB"
    "h2F0dG5ldHOIAAAAAAAAAACEZXRoMpA7CIeVAAAgCf__________gmlkgnY0gmlwhBKNA4qJc2VjcDI1NmsxoQKbBS4ROQ_s"
    "ldJm5tMgi36qm5I5exKJFb4C8dDVS_otAoN0Y3CCIyiDdWRwgiMo";
constexpr std::string_view quic =
    "enr:-MS4QEyTlybz9KMHKN7pXHOvlD8Q1muUXN7mbeUCPjSyKOEYScKDpmkaxxuE8DOC-YlCIqweCQpEw8uLG4s4z0huDAEU"
    "h2F0dG5ldHOIAAAAAAAGAACEZXRoMpBprg6ZBQFwAP__________gmlkgnY0gmlwhIjzqrKEcXVpY4IjKYlzZWNwMjU2azGh"
    "A-tFvPZaDfibme3y3o9xderqssFhY1Pnjw6AwqwreQz7iHN5bmNuZXRzAIN0Y3CCIyiDdWRwgiMo";

void rejects(auto action) {
    try {
        action();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("expected directory rejection");
}

void sequences() {
    using enum PeerUpdate;
    rejects([] { PeerDirectory bad(0); });
    rejects([] { PeerDirectory bad(PeerDirectory::max_capacity + 1); });
    PeerDirectory directory(1);
    auto id = Enr::parse(discovery).node_id;
    ensure(directory.add(discovery) == Added && directory.add(discovery) == Duplicate &&
               directory.add(tcp) == Full && directory.size() == directory.capacity(),
           "identity bound failed");
    std::string forged(discovery);
    forged.back() = '4';
    rejects([&] { directory.add(forged); });
    auto boot = [&](const PeerDirectory &d) { return d.select(PeerRole::Bootnode, Spec{}, 0, {}); };
    ensure(boot(directory).size() == 1 && directory.add(conflicting) == Conflict &&
               directory.add(conflicting) == Duplicate && directory.add(discovery) == Duplicate &&
               boot(directory).empty(),
           "same-sequence conflict escaped quarantine");
    const auto &entry = directory.entries().at(id);
    ensure(entry.conflicted && entry.text == discovery && entry.conflict_text == conflicting,
           "lost conflict evidence");
    PeerDirectory restored(1);
    ensure(restored.add(entry.conflict_text) == Added && restored.add(entry.text) == Conflict &&
               boot(restored).empty(),
           "reloading in reverse order lost quarantine");
    auto &stored = PeerDirectoryFixture::stored(directory, id);
    stored.sequence = 0;
    ensure(directory.add(conflicting) == Replaced && !entry.conflicted && entry.conflict_text.empty() &&
               entry.text == conflicting && entry.enr.tcp == 30303 && !entry.enr.udp &&
               boot(directory).empty(),
           "newer record retained old endpoint or conflict");
    stored.sequence = UINT64_MAX;
    ensure(directory.add(discovery) == Stale && entry.text == conflicting && !entry.enr.udp &&
               !entry.conflicted && entry.enr.sequence == UINT64_MAX,
           "address or sequence rollback");
}

void roles() {
    using enum PeerRole;
    PeerDirectory a, b;
    for (auto text : {tcp, quic, discovery})
        a.add(text);
    for (auto text : {discovery, quic, tcp})
        b.add(text);
    Spec s;
    auto first = a.select(Bootnode, s, 0, {});
    auto second = b.select(Bootnode, s, 0, {});
    ensure(first.size() == 3 && first.size() == second.size(), "missing bootnode");
    for (usize i = 0; i < first.size(); ++i)
        ensure(first[i]->text == second[i]->text &&
                   (!i || first[i - 1]->enr.node_id < first[i]->enr.node_id),
               "unstable discovery order");
    ensure(a.select(Bootnode, s, 0, {}, 0).empty(), "ignored zero limit");
    rejects([&] { a.select(Bootnode, s, 0, {}, PeerDirectory::max_capacity + 1); });

    // Signed Holesky Deneb record, with Lighthouse's fork version and genesis.
    auto genesis = chunk(unhex("0x9143aa7c615a7f7115e2b6aac319c03529df8242ae705fba9df39b79c59fa8b1"));
    s.epochs.fill(FAR_FUTURE);
    std::fill_n(s.epochs.begin(), usize(Fork::Deneb) + 1, 0);
    s.versions[usize(Fork::Deneb)] = {5, 1, 0x70, 0};
    auto compatible = a.select(Consensus, s, 29696, genesis);
    ensure(compatible.size() == 1 && compatible.front()->text == quic &&
               a.select(Consensus, s, 29696, Root{1}).empty() &&
               a.select(Custody, s, 29696, genesis).empty(),
           "wrong signed network or role selection");

    // The following BPO and custody assignments are controlled policy inputs.
    s = Spec{};
    auto now = s.start_of(Fork::Fulu);
    auto next = s.blob_schedule.front().first;
    auto left = Enr::parse(tcp).node_id;
    auto right = Enr::parse(quic).node_id;
    if (right < left)
        std::swap(left, right);
    for (const auto &id : {left, right}) {
        auto &peer = PeerDirectoryFixture::stored(a, id);
        peer.eth2 = EnrForkId{fork_digest(s, now, genesis), s.version(Fork::Fulu), next};
        peer.next_fork_digest = fork_digest(s, next, genesis);
        peer.custody_group_count = s.custody_requirement;
    }
    auto &earlier = PeerDirectoryFixture::stored(a, left);
    earlier.next_fork_digest->front() ^= 1;
    earlier.custody_group_count = s.custody_requirement - 1;
    auto selected = a.select(Consensus, s, now, genesis, 1);
    auto custody = a.select(Custody, s, now, genesis);
    ensure(selected.size() == 1 && selected[0]->enr.node_id == right && custody == selected &&
               a.select(Consensus, s, now, genesis).size() == 2 &&
               a.select(Consensus, s, next, genesis).empty(),
           "fork ranking or custody eligibility mismatch");
}
} // namespace

int main() {
    try {
        sequences();
        roles();
        std::cout << "Peer directory checked signed conflicts, sequence bounds, fork and custody roles\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
