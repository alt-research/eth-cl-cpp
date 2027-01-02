// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_req.hpp"
#include "cl/light_binary.hpp"
#include "cl/node.hpp"
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <unistd.h>

using namespace cl;
using enum rpc::Protocol;
namespace {
struct Temporary {
    fs::path path;
    Temporary() {
        auto name = (fs::temp_directory_path() / "light-req.XXXXXX").string();
        ensure(mkdtemp(name.data()), "cannot create test directory");
        path = name;
    }
    ~Temporary() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};
void rejects(auto test) {
    try {
        test();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted invalid light request, proof or archive");
}
struct Peer {
    const LightResponder &server;
    const Spec &spec;
    Root genesis;
    std::vector<rpc::Chunk> query(rpc::Request q, std::optional<Bytes<4>> digest = {}) const {
        rpc::Response reader(spec, genesis, q);
        std::vector<rpc::Chunk> chunks;
        server.respond(q.method, q.write(spec), [&](View bytes) {
            if (digest)
                ensure(bytes.size() > 5 && !bytes[0] && std::ranges::equal(bytes.subspan(1, 4), *digest),
                       "unexpected response context");
            chunks.push_back(reader.read(bytes));
            ensure(bytes.empty(), "trailing light response bytes");
        });
        reader.finish();
        return chunks;
    }
    template <class T> T one(rpc::Request q, std::optional<Bytes<4>> digest = {}) const {
        auto chunks = query(q, digest);
        ensure(chunks.size() == 1, "expected one light response");
        return std::get<T>(std::move(chunks.front()));
    }
    void missing(rpc::Request q) const {
        ensure(one<rpc::Error>(q).code == 3, "expected ResourceUnavailable");
    }
    void failures(const Root &root) const {
        auto never = [](View) { throw std::runtime_error("emitted invalid data"); };
        rejects([&] { server.respond(Ping, {}, never); });
        for (auto method : {LightFinality, LightOptimistic, LightBootstrap, LightUpdates})
            rejects([&] { server.respond(method, Buffer{1}, never); });
        auto msg = rpc::Request{LightBootstrap, root}.write(spec);
        msg.push_back(1);
        rejects([&] { server.respond(LightBootstrap, msg, never); });
        Buffer bad(16); // zero count, then overflowing period range
        rejects([&] { server.respond(LightUpdates, wire::message(bad, 16), never); });
        std::fill_n(bad.begin(), 8, 255);
        bad[8] = 2;
        rejects([&] { server.respond(LightUpdates, wire::message(bad, 16), never); });
        msg = rpc::Request{LightUpdates, rpc::Range{0, 2}}.write(spec);
        unsigned sent = 0;
        rejects([&] {
            server.respond(LightUpdates, msg, [&](View) {
                ++sent;
                throw Invalid("interrupted stream");
            });
        });
        ensure(sent == 1, "continued after stream interruption");
    }
};
void check_finality(const Spec &s, const LightClientUpdate &update, const Root &trusted,
                    const Root &expected, const std::map<u64, BeaconState> &states) {
    const auto &start = states.at(0);
    const auto &post = states.at(16);
    const auto root = hash_tree_root(s, post);
    const auto now = update.signature_slot;
    const auto head = verified_finality(s, start, trusted, s.fork, update, now);
    ensure(head.beacon == update.finalized_header.beacon && hash_tree_root(s, head.beacon) == expected &&
               head.execution == post.latest_execution_payload_bid.parent_block_hash,
           "wrong finalized block from Fulu genesis");
    auto poll = [&](const LightClientUpdate &u) {
        return verified_finality(s, post, root, s.fork, u, now);
    };
    ensure(poll(update).beacon == head.beacon, "repeated finality changed the trusted block");
    auto conflict = post;
    conflict.latest_block_header.parent_root[0] ^= 1;
    rejects([&] { verified_finality(s, conflict, root, s.fork, update, now); });
    auto wrong = root;
    wrong[0] ^= 1;
    rejects([&] { verified_finality(s, post, wrong, s.fork, update, now); });
    const auto &later = states.at(17);
    rejects([&] { verified_finality(s, later, hash_tree_root(s, later), s.fork, update, now); });
    rejects([&] { verified_finality(s, post, root, s.fork, update, now - 1); });
    rejects([&] { verified_finality(s, post, root, Fork::Heze, update, now); });
    auto config = s;
    config.checks_signatures = false;
    rejects([&] { verified_finality(config, post, root, s.fork, update, now); });
    auto invalid = [&](auto change) {
        auto anchor = start;
        change(anchor);
        rejects([&] { verified_finality(s, anchor, trusted, s.fork, update, now); });
    };
    invalid([](auto &a) { ++a.slot; });
    invalid([&](auto &a) { a.latest_block_header.state_root = trusted; });
    invalid([](auto &a) { a.fork.current_version[0] ^= 1; });
    invalid([](auto &a) { a.genesis_validators_root[0] ^= 1; });
    invalid([](auto &a) { a.next_sync_committee.pubkeys.pop(); });
    auto bad = update;
    bad.sync_aggregate.sync_committee_signature[0] ^= 1;
    rejects([&] { poll(bad); });
    bad = update;
    bad.finality_branch.edit(0)[0] ^= 1;
    rejects([&] { poll(bad); });
    bad = update;
    bad.finalized_header.execution_branch.edit(0)[0] ^= 1;
    rejects([&] { poll(bad); });
    bad = update;
    bad.sync_aggregate.sync_committee_bits.bytes.push_back(0xff);
    rejects([&] { poll(bad); });

    // Isolate period selection with the same signed message and fork schedule.
    // In this synthetic schedule the signature lands in period one, then two.
    config = s;
    config.epochs_per_sync_committee_period = now / s.slots_per_epoch;
    auto rotated = start;
    rotated.next_sync_committee = start.current_sync_committee;
    rotated.current_sync_committee = zero<SyncCommittee>(s);
    const auto rotated_root = hash_tree_root(s.at(Fork::Fulu), rotated);
    auto verify = [&] {
        return verified_finality(config, rotated, rotated_root, s.fork, update, now);
    };
    ensure(verify().beacon == head.beacon, "did not use the trusted next committee");
    config.epochs_per_sync_committee_period /= 2;
    rejects(verify);
}
void exercise(const fs::path &dir, bool devnet) {
    Temporary tmp;
    auto spec = read_network(text(dir / "config.yaml"));
    auto initial = read_file(dir / (devnet ? "states/start.ssz" : "initial_state.ssz_snappy"));
    auto state = load_state(spec, initial);
    auto genesis = state.genesis_validators_root;
    std::map<std::string, fs::path> files;
    for (auto &entry : fs::directory_iterator(dir)) {
        auto name = entry.path().filename().string();
        if (auto pos = name.find("_0x"); pos != std::string::npos)
            files.emplace(name.substr(0, pos), entry.path());
    }
    auto fixture = [&](const std::string &key) { return read_file(files.at(key)); };
    Options opts;
    opts.quiet = true;
    opts.archive_dir = tmp.path;
    opts.source = "offline";
    std::map<u64, Root> roots;
    std::map<u64, BeaconState> anchors;
    anchors.emplace(0, state);
    Root trusted;
    std::vector<fs::path> ranges;
    auto open = [&](Root anchor, Root terminal) {
        auto fork = spec;
        auto start = load_state(fork, initial);
        return LightResponder::open(fork, std::move(start), anchor, terminal, ranges);
    };
    const u64 split = devnet ? 16 : 1, end = devnet ? 39 : 89;
    const Bytes<4> fulu{0xb1, 0x1e, 0x37, 0xf7};
    for (u64 target : {split, end}) {
        Chain chain(spec, state, opts);
        if (!state.slot) {
            trusted = chain.root;
            roots[0] = chain.head;
        }
        chain.fetch = [&](u64 slot, const Root &) {
            return read_file(dir / "envelopes" / (std::to_string(slot) + ".ssz"));
        };
        for (u64 slot = state.slot + 1; slot <= target; ++slot) {
            auto n = std::to_string(slot);
            // Follow only the branch selected by the final new_head step.
            if (!devnet && !(slot == 1 || slot == 3 || slot == 7 || slot == 13 ||
                             (24 <= slot && slot <= 39) || (50 <= slot && slot <= 63) || slot >= 65))
                continue;
            auto block = devnet
                             ? read_file(dir / "blocks" / (std::string(8 - n.size(), '0') + n + ".ssz"))
                             : fixture("block_" + n);
            chain.apply(block, slot);
            roots[slot] = chain.head;
            if (devnet && (slot == 16 || slot == 17))
                anchors.emplace(slot, state);
        }
        chain.finish();
        chain.persist();
        spec = chain.step.s;
        ranges.clear();
        for (auto &entry : fs::directory_iterator(tmp.path / "ranges"))
            ranges.push_back(entry.path());
        std::ranges::sort(ranges);
        if (target == split) {
            auto [branch, server] = open(trusted, chain.head);
            Peer peer{server, spec, genesis};
            if (devnet) {
                // The signature slot is Gloas, but the attested block and context are Fulu.
                auto update = peer.one<LightClientOptimisticUpdate>({LightOptimistic}, fulu);
                ensure(update.signature_slot == 16 && update.attested_header.beacon.slot == 15,
                       "incorrect cross-fork optimistic update");
            } else {
                peer.missing({LightFinality});
                peer.missing({LightOptimistic});
                ensure(peer.query({LightUpdates, rpc::Range{0, 1}}).empty(), "no votes at slot 1");
            }
        }
    }
    ensure(ranges.size() == 2, "expected two archive ranges");
    auto terminal = roots.at(end);
    auto [branch, server] = open(trusted, terminal);
    Peer peer{server, spec, genesis};
    auto bootstrap = [&](u64 slot) {
        auto root = roots.at(slot);
        auto seed = peer.one<LightClientBootstrap>({LightBootstrap, root});
        LightStore checked(spec.at(spec.fork_at(slot / spec.slots_per_epoch)), genesis, root, seed);
        ensure(checked.finalized().beacon.slot == slot, "wrong bootstrap slot");
        return seed;
    };
    bootstrap(end);
    peer.missing({LightBootstrap, Root{}});
    auto finality = peer.one<LightClientFinalityUpdate>({LightFinality});
    auto optimistic = peer.one<LightClientOptimisticUpdate>({LightOptimistic});
    auto proof = expand_light_update(spec, finality);
    if (devnet) {
        auto best = peer.one<LightClientUpdate>({LightUpdates, rpc::Range{0, 1}}, fulu);
        ensure(best.attested_header.beacon.slot == 1 && best.signature_slot == 2 &&
                   finality.finalized_header.beacon.slot == 16 && finality.signature_slot == end &&
                   optimistic.attested_header.beacon.slot == end - 1 && optimistic.signature_slot == end,
               "incorrect Fulu to Gloas history");
        bootstrap(16);
        check_finality(spec, proof, trusted, roots.at(16), anchors);
        return;
    }
    peer.failures(terminal);
    ensure(encode(spec, finality) == fixture("finality_update_88") &&
               encode(spec, optimistic) == fixture("optimistic_update_88"),
           "latest SSZ differs");
    // Each official update has a valid signature from only six of 32 seats.
    LightStore(spec, genesis, roots.at(72), bootstrap(72)).apply(spec.fork, proof, end);
    ensure(proof.sync_aggregate.sync_committee_bits.count() == 6, "wrong minority fixture");
    rejects([&] { verified_finality(spec, anchors.at(0), trusted, spec.fork, proof, end); });
    for (u64 slot : {0, 7, 13, 24, 32, 39, 56, 63, 72})
        ensure(encode(spec, bootstrap(slot)) == fixture("bootstrap_" + std::to_string(slot)),
               "bootstrap SSZ differs");
    auto best = peer.query({LightUpdates, rpc::Range{0, 128}});
    ensure(best.size() == 2 && peer.query({LightUpdates, rpc::Range{0, UINT64_MAX}}).size() == 2 &&
               peer.query({LightUpdates, rpc::Range{2, 128}}).empty() &&
               peer.query({LightUpdates, rpc::Range{UINT64_MAX, 1}}).empty(),
           "wrong range limits");
    for (u64 period : {0, 1}) {
        auto update = peer.one<LightClientUpdate>({LightUpdates, rpc::Range{period, 1}});
        auto expected = fixture(period ? "update_88" : "update_13");
        ensure(encode(spec, update) == expected &&
                   encode(spec, std::get<LightClientUpdate>(best.at(period))) == expected,
               "update SSZ differs");
        u64 slot = period ? 72 : 0;
        auto seed = bootstrap(slot);
        const auto root = roots.at(slot);
        LightStore store(spec, genesis, root, seed);
        store.apply(spec.fork, update, end);
        update.sync_aggregate.sync_committee_signature[0] ^= 1;
        rejects([&] { store.apply(spec.fork, update, end); });
        if (period == 1) {
            // The six-vote update must survive a failed replacement, the
            // caller reusing the wire object and an independent store copy.
            const auto expected = update.finalized_header.beacon.slot > slot
                                      ? update.finalized_header.beacon
                                      : update.attested_header.beacon;
            update = {};
            auto copy = store;
            const auto deadline = slot + spec.slots_per_epoch * spec.epochs_per_sync_committee_period;
            store.timeout(deadline);
            ensure(store.finalized().beacon.slot == slot && !store.has_next_committee(),
                   "minority update advanced before timeout");
            store.timeout(deadline + 1);
            ensure(copy.finalized().beacon.slot == slot && !copy.has_next_committee(),
                   "timeout mutated another store");
            copy.timeout(deadline + 1);
            ensure(store.finalized().beacon == expected && store.has_next_committee() &&
                       copy.finalized().beacon == expected && copy.has_next_committee(),
                   "timeout lost the retained update");
        }
        seed.current_sync_committee_branch.edit(0)[0] ^= 1;
        rejects([&] { LightStore invalid(spec, genesis, root, seed); });
    }
    rejects([&] {
        auto network = spec;
        auto start = load_state(network, initial);
        network.checks_signatures = false;
        LightResponder::open(network, std::move(start), trusted, terminal, ranges);
    });
    rejects([&] { open({}, terminal); });
    rejects([&] { open(trusted, roots.at(88)); });
    std::ranges::reverse(ranges);
    rejects([&] { open(trusted, terminal); });
    std::ranges::reverse(ranges);
    std::ofstream(ranges[0] / "blocks/00000000000000000001.ssz", std::ios::binary).put(0);
    rejects([&] { branch.block_at(1); });
    rejects([&] { open(trusted, terminal); });
    // The cached objects are independent of any later changes on disk.
    ensure(encode(spec, peer.one<LightClientFinalityUpdate>({LightFinality})) ==
               fixture("finality_update_88"),
           "cached light data changed");
}
} // namespace

int main(int argc, char **argv) try {
    ensure(argc == 3, "usage: light-req-test MINIMAL_VECTORS DEVNET");
    for (auto fork : {"altair", "bellatrix", "capella", "deneb", "electra", "fulu"})
        exercise(fs::path(argv[1]) / fork /
                     "light_client/data_collection/pyspec_tests/light_client_data_collection",
                 false);
    std::cout
        << "Light req/resp matched 78 upstream SSZ objects across six forks and passed failure checks\n";
    exercise(argv[2], true);
    std::cout << "Light req/resp passed Fulu to Gloas cross-fork history and signature context\n";
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
