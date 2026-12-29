// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_req.hpp"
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
    if (devnet) {
        auto best = peer.one<LightClientUpdate>({LightUpdates, rpc::Range{0, 1}}, fulu);
        ensure(best.attested_header.beacon.slot == 1 && best.signature_slot == 2 &&
                   finality.finalized_header.beacon.slot == 16 && finality.signature_slot == end &&
                   optimistic.attested_header.beacon.slot == end - 1 && optimistic.signature_slot == end,
               "incorrect Fulu to Gloas history");
        bootstrap(16);
        return;
    }
    peer.failures(terminal);
    ensure(encode(spec, finality) == fixture("finality_update_88") &&
               encode(spec, optimistic) == fixture("optimistic_update_88"),
           "latest SSZ differs");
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
        auto apply = [&] { LightStore(spec, genesis, root, seed).apply(spec.fork, update, end); };
        apply();
        update.sync_aggregate.sync_committee_signature[0] ^= 1;
        rejects(apply);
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
