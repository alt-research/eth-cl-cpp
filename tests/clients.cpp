// SPDX-License-Identifier: GPL-3.0-only
// Run externally maintained inputs in place. See tools/references.tsv for pins.
#include "cl/node.hpp"
#include "cl/execution.hpp"
#include "cl/light.hpp"
#include "cl/kzg.hpp"
#include "fixtures.hpp"
#include <iostream>
#include <limits>
#include <set>
#include <sstream>
#include <map>
using std::string;

namespace cl {
static bool trace_files = false;
static std::set<fs::path> inputs;
void record_fixture(const fs::path &p) {
    if (trace_files)
        inputs.insert(p);
}
void check_state_case(Spec, const fs::path &, const std::string &, const std::string &);
} // namespace cl
using namespace cl;
namespace {
template <class T> T load(const Spec &s, const fs::path &path) {
    auto bytes = read_file(path);
    auto object = decode<T>(s, bytes);
    ensure(encode(s, object) == bytes, "SSZ roundtrip mismatch");
    return object;
}
template <class F> void reject(F operation, std::string_view reason = {}) {
    try {
        operation();
    } catch (const Invalid &e) {
        if (reason.empty() || std::string_view(e.what()) == reason)
            return;
        throw;
    }
    throw Invalid("accepted invalid input");
}
void envelope(const fs::path &path, u64 slot) {
    Spec s(false, Fork::Gloas);
    auto signed_env = load<SignedExecutionPayloadEnvelope>(s, path);
    const auto &e = signed_env.message;
    NewPayloadRequest r;
    r.execution_payload = e.payload;
    r.execution_requests = e.execution_requests;
    r.parent_beacon_block_root = e.parent_beacon_block_root;
    ensure(e.payload.slot_number == slot && execution_hash(s, r) == e.payload.block_hash,
           "incorrect execution header");
    if (slot == 11411808)
        ensure(hex(e.payload.block_hash) ==
                   "0xc65d9b821d3ed3edd2a7a4b6534bbb3fe2e2b0cc5c8d1c374a65adc479fd9e7d",
               "Teku block hash");
    if (slot == 11451369)
        ensure(e.payload.transactions.size() == 72, "Lodestar transaction count");
    r.parent_beacon_block_root[8] ^= 1;
    ensure(execution_hash(s, r) != e.payload.block_hash, "uncommitted parent root");
}
void blob(const fs::path &path, const Kzg &kzg) {
    Spec s(false, Fork::Deneb);
    auto b = load<BlobSidecar>(s, path);
    ensure(blob_included(s, b), "blob inclusion proof");
    ensure(kzg.blob(b), "invalid blob KZG proof");
    b.kzg_proof[5] ^= 1;
    ensure(!kzg.blob(b), "bad blob proof accepted");
    b.kzg_commitment[0] ^= 1;
    ensure(!blob_included(s, b), "wrong commitment accepted");
}
void lighthouse(const fs::path &path, Fork fork, const Kzg &kzg, const fs::path &bundles) {
    Spec s(false, fork);
    auto bundle = read_file(bundles / "test_blobs_bundle_v2.ssz");
    auto cells = read_file(bundles / "test_blobs_bundle_v2_cells.ssz");
    ensure(offset_at(bundle, 0) == 12 && offset_at(bundle, 4) == 60 &&
               offset_at(bundle, 8) == 60 + 128 * 48 && bundle.size() == 60 + 128 * 48 + 131072 &&
               cells.size() == 128 * 2048,
           "Lighthouse bundle layout");
    Pubkey commitment;
    std::copy_n(bundle.begin() + 12, 48, commitment.begin());
    auto raw = read_file(path);
    auto bytes = View(raw);
    usize start = offset_at(bytes, 0);
    ensure(start == 4 * s.number_of_columns, "wrong column count");
    std::vector<bool> seen(s.number_of_columns);
    for (usize i = 0; i < seen.size(); ++i) {
        auto end = i + 1 < seen.size() ? offset_at(bytes, 4 * (i + 1)) : bytes.size();
        ensure(end > start && end <= bytes.size(), "column offset");
        auto column = bytes.subspan(start, end - start);
        auto c = decode<DataColumnSidecar>(s, column);
        ensure(c.index < seen.size() && !seen[c.index], "duplicate column");
        seen[c.index] = true;
        ensure(column_dimensions(s, c, 1), "wrong column dimensions");
        ensure(std::ranges::equal(encode(s, c), column), "sidecar re-encoding");
        ensure(c.index == i &&
                   std::ranges::equal(c.column[0].items(), View(cells).subspan(i * 2048, 2048)) &&
                   std::ranges::equal(c.kzg_proofs[0], View(bundle).subspan(60 + 48 * i, 48)),
               "wrong cell or proof");
        auto keys = std::span(&commitment, 1);
        ensure(kzg.column(s, c, keys), "column did not verify");
        c.index = (i + 1) % s.number_of_columns;
        ensure(!kzg.column(s, c, keys), "proof verified at another index");
        start = end;
    }
}
void nimbus(const fs::path &dir, const Root &genesis) {
    Spec s(false, Fork::Capella);
    auto trusted = chunk(unhex("15cf56ebf887ede9cf3fc10a26ec83828628932c100e42c98c84f83da710c863"));
    auto b = load<LightClientBootstrap>(s, dir / "bootstrap.ssz");
    LightStore store(s, genesis, trusted, b);
    auto raw = read_file(dir / "updates.ssz");
    auto bytes = View(raw);
    usize count = 0;
    while (!bytes.empty()) {
        auto n = read_slot(bytes, 0);
        ensure(n > 4 && n <= bytes.size() - 8, "update framing");
        Bytes<4> digest;
        std::copy_n(bytes.begin() + 8, 4, digest.begin());
        auto fork = digest_fork(s, digest, genesis);
        auto update = decode<LightClientUpdate>(s.at(fork), bytes.subspan(12, n - 4));
        auto altered = update;
        auto &bits = altered.sync_aggregate.sync_committee_bits;
        ensure(bits.count() > 0, "empty Nimbus update");
        for (usize id = 0; id < bits.size(); ++id)
            if (bits.get(id)) {
                bits.set(id, false);
                break;
            }
        reject([&] { store.apply(fork, altered, altered.signature_slot); });
        store.apply(fork, update, update.signature_slot);
        bytes = bytes.subspan(n + 8);
        ++count;
    }
    auto fin = load<LightClientFinalityUpdate>(s, dir / "finUpdate.ssz");
    auto update = zero<LightClientUpdate>(s);
    update.attested_header = fin.attested_header;
    update.finalized_header = fin.finalized_header;
    update.finality_branch = fin.finality_branch;
    update.sync_aggregate = fin.sync_aggregate;
    update.signature_slot = fin.signature_slot;
    store.apply(s.fork, update, fin.signature_slot);
    auto opt = load<LightClientOptimisticUpdate>(s, dir / "optUpdate.ssz");
    update = zero<LightClientUpdate>(s);
    update.attested_header = opt.attested_header;
    update.sync_aggregate = opt.sync_aggregate;
    update.signature_slot = opt.signature_slot;
    store.apply(s.fork, update, opt.signature_slot);
    ensure(count == 21 && store.finalized().beacon == fin.finalized_header.beacon &&
               store.optimistic().beacon == opt.attested_header.beacon,
           "light client head mismatch");
    std::cout << "Nimbus range updates " << count << "\n";
}
// These three archived transition fixtures predate the v1.7.3 fork-slot
// correction. Check that normal import rejects them. For diagnosis only,
// replay after restoring the old bit at the boundary and check every root.
void legacy_caplin(const fs::path &dir) {
    reject([&] { check_state_case(Spec(false, Fork::Gloas), dir, "transition", "blocks"); },
           "a block has the wrong state root");
    Spec s(false, Fork::Fulu);
    for (auto f : FORKS)
        if (f <= s.fork)
            s.epochs[usize(f)] = 0;
    s.epochs[usize(Fork::Gloas)] = 2;
    const auto boundary = 2 * s.slots_per_epoch;
    auto state = load<BeaconState>(s, dir / "pre.ssz_snappy");
    Shared cache;
    Step step(s, state, cache);
    for (usize i = 0;; ++i) {
        auto path = dir / ("blocks_" + std::to_string(i) + ".ssz_snappy");
        if (!fs::exists(path))
            break;
        auto raw = read_file(path);
        auto slot = read_slot(raw, offset_at(raw, 0));
        if (slot >= boundary && state.slot < boundary) {
            step.process_slots(boundary);
            ensure(!state.execution_payload_availability.get(boundary),
                   "fork-slot availability must start clear");
            state.execution_payload_availability.set(boundary, true);
        }
        step.apply(decode<SignedBeaconBlock>(s.at(slot >= boundary ? Fork::Gloas : Fork::Fulu), raw));
    }
    ensure(encode(step.s, state) == read_file(dir / "post.ssz_snappy"), "legacy checkpoint mismatch");
}
void ream(const fs::path &dir, const fs::path &config) {
    Spec s(false);
    configure(s, config);
    auto st = load_state(s, read_file(dir / "states/grandparent_state_9552074.ssz_snappy"));
    Options opts;
    opts.quiet = true;
    Chain chain(s, st, opts);
    auto grandparent =
        load<SignedBeaconBlock>(chain.step.s, dir / "blocks/grandparent_9552074.ssz_snappy");
    auto ancestor = load<SignedBeaconBlock>(chain.step.s, dir / "blocks/ancestor_9551968.ssz_snappy");
    ensure(grandparent.message.slot == 9552074 && ancestor.message.slot == 9551968 &&
               hash_tree_root(chain.step.s, grandparent.message) == chain.head,
           "Ream ancestry");
    chain.apply(read_file(dir / "blocks/parent_9552075.ssz_snappy"), 9552075);
    ensure(encode(chain.step.s, st) == read_file(dir / "states/parent_state_9552075.ssz_snappy"),
           "Sepolia post-state mismatch");
    chain.apply(read_file(dir / "blocks/child_9552076.ssz_snappy"), 9552076);
    chain.finish();
}
#include "ream_api.inc"
} // namespace
void builder_examples(const fs::path &, Fork);
void ethlambda_builder(const fs::path &);
void teku_benchmarks(const fs::path &);
void teku_truncated(const fs::path &);
void teku_transition(const fs::path &);
void teku_genesis(const fs::path &);
void prysm_genesis(const fs::path &);
void caplin_block(const fs::path &);
void caplin_roots(const fs::path &);
void caplin_storage(const fs::path &);
void caplin_fork(const fs::path &, bool);
void caplin_blob(const fs::path &, const Kzg &);
void caplin_epoch(const fs::path &);
void preset_defaults(const fs::path &);
void nethermind_gloas(const fs::path &);
void nethermind_light(const fs::path &);
void nethermind_gnosis(const fs::path &);
void nethermind_gossip();
void wire_lodestar(const fs::path &);
void wire_ethlambda(const fs::path &);
void wire_framing();
void wire_topics();
void lighthouse_numbers(const fs::path &);
void grandine_envelope(const fs::path &);
void cell_cases(const fs::path &, const Kzg &, const string &);
void corpus_ethlambda(const fs::path &);
void corpus_lodestar(const fs::path &);
void corpus_lodestar_bls(const fs::path &);
int main(int argc, char **argv) {
    trace_files = argc == 3 && std::string_view(argv[2]) == "--trace";
    if (argc != 2 && !trace_files) {
        std::cerr << "usage: clients REFERENCE_DIR [--trace]\n";
        return 2;
    }
    const fs::path dir = argv[1];
    set_threads(4);
    usize ok = 0, failed = 0;
    auto test = [&](const std::string &name, auto fn) {
        try {
            fn();
            std::cout << "PASS " << name << std::endl;
            ++ok;
        } catch (const std::exception &e) {
            std::cerr << "FAIL " << name << "  " << e.what() << std::endl;
            ++failed;
        }
    };
    for (auto f : {Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas})
        test("Builder specs " + string(names[usize(f)]),
             [&] { builder_examples(dir / "builder-specs/examples", f); });
    test("Ethlambda builder example parity", [&] { ethlambda_builder(dir); });
    auto archives = dir / "teku/eth-benchmark-tests/src";
    test("Teku 3368 benchmark block encodings and parent links", [&] { teku_benchmarks(archives); });
    test("Teku truncated benchmark rejected", [&] { teku_truncated(archives); });
    test("Teku CLI blocks 8 through 10", [&] {
        teku_transition(dir /
                        "teku/teku/src/test/resources/tech/pegasys/teku/cli/subcommand/transition");
    });
    test("Teku network genesis states", [&] { teku_genesis(dir / "teku/ethereum"); });
    test("Prysm genesis states", [&] { prysm_genesis(dir / "prysm"); });
    test("Caplin 11 Bellatrix epoch steps", [&] { caplin_epoch(dir / "erigon/cl"); });
    auto cl_dir = dir / "erigon/cl";
    test("Caplin state roots and core encodings", [&] { caplin_roots(cl_dir); });
    test("Caplin snapshots and Gnosis Deneb", [&] { caplin_storage(cl_dir); });
    test("Caplin Capella transition and unexpected withdrawal", [&] { caplin_block(cl_dir); });
    test("Caplin Phase0 fork graph", [&] { caplin_fork(cl_dir, false); });
    test("Caplin Altair fork choice, vote and late sibling", [&] { caplin_fork(cl_dir, true); });
    test("Lambda proposer SSZ", [&] {
        auto lambda = dir / "lambda_ethereum_consensus/test/fixtures/validator/proposer";
        Spec s(true, Fork::Electra);
        load<BeaconState>(s, lambda / "beacon_state.ssz_snappy");
        load<SignedBeaconBlock>(s, lambda / "empty_signed_beacon_block.ssz_snappy");
    });
    test("Nimbus optimistic signature slot", [&] {
        Spec s(false, Fork::Capella);
        auto opt = load<LightClientOptimisticUpdate>(
            s, dir / "nimbus-eth2/beacon_chain/libnimbus_lc/test_files/optimistic_update.ssz");
        ensure(opt.signature_slot == 6730887 && opt.attested_header.beacon.slot == 6730886,
               "Nimbus optimistic slots");
    });
    test("Consensus specification configs and presets",
         [&] { preset_defaults(dir / "consensus-specs"); });
    test("Ethlambda SSZ seeds and light rules", [&] { corpus_ethlambda(dir / "ethlambda"); });
    test("Lodestar BLS corpus", [&] { corpus_lodestar_bls(dir / "lodestar/test/fuzz/corpus"); });
    test("Lodestar SSZ seeds and signed blocks",
         [&] { corpus_lodestar(dir / "lodestar/test/fuzz/corpus"); });
    Spec mainnet(false, Fork::Phase0);
    Spec minimal(true, Fork::Phase0);
    const auto genesis =
        chunk(unhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"));
    for (auto path :
         {"mainnet/metadata/genesis.ssz", "grandine/predefined_chains/assets/mainnet_genesis_state.ssz",
          "ethlambda/bin/ethlambda/tests/fixtures/networks/mainnet/genesis.ssz",
          "prysm/beacon-chain/db/kv/testdata/mainnet.genesis.ssz",
          "teku/ethereum/networks/src/main/resources/tech/pegasys/teku/networks/mainnet-genesis.ssz"})
        test(path, [&] {
            auto state = load<BeaconState>(mainnet, dir / path);
            ensure(state.genesis_validators_root == genesis &&
                       hex(hash_tree_root(mainnet, state)) ==
                           "0x7e76880eb67bbdc86250aa578958e9d0675e64e714337855204fb5abaaf82c2b",
                   "mainnet genesis");
        });
    auto prysm = dir / "prysm/beacon-chain/core/blocks/testdata";
    test("Prysm beaconfuzz 78", [&] {
        auto s = mainnet;
        s.checks_signatures = false;
        auto a = load<Attestation>(s, prysm / "beaconfuzz_78_attestation.ssz");
        auto state = load<BeaconState>(s, prysm / "beaconfuzz_78_beacon.ssz");
        Shared cache;
        Step step(s, state, cache);
        reject([&] { step.process_attestation(a, 0); }, "there is no such committee");
    });
    test("Prysm beaconfuzz 91", [&] {
        auto slash = load<ProposerSlashing>(mainnet, prysm / "beaconfuzz_91_proposer_slashing.ssz");
        auto state = load<BeaconState>(mainnet, prysm / "beaconfuzz_91_beacon.ssz");
        Shared cache;
        Step step(mainnet, state, cache);
        reject([&] { step.check_proposer_slashing(slash); }, "a proposer can't be slashed");
    });
    test("Prysm invalid offset", [&] {
        auto data = read_file(dir / "prysm/proto/eth/v1/testdata/invalid-offset.attestation.ssz");
        reject([&] { (void)decode<Attestation>(mainnet, data); });
    });
    const auto teku = dir / "teku/ethereum/spec/src/test/resources/tech/pegasys/teku/spec";
    test("Prysm 16384 validators and 128 attestations", [&] {
        auto folder = dir / "prysm/testing/benchmark/benchmark_files";
        auto s = mainnet;
        s.shard_committee_period = 0;
        s.min_validator_withdrawability_delay = 0;
        auto state = load<BeaconState>(s, folder / "bState1Epoch-128Atts-16384Vals.ssz");
        auto block = load<SignedBeaconBlock>(s, folder / "fullBlock-128Atts-16384Vals.ssz");
        ensure(block.message.body.attestations.size() == 128, "wrong benchmark block");
        Shared cache;
        Step(s, state, cache).apply(block);
        check_state(s, state);
        auto other = load<BeaconState>(s, folder / "bState2Epochs-128Atts-16384Vals.ssz");
        Shared other_cache;
        Step step(s, other, other_cache);
        step.process_epoch();
        step.settle();
    });
    test("Teku minimal fuzzer operations and blocks", [&] {
        usize count = 0;
        for (auto &entry :
             fs::recursive_directory_iterator(dir / "teku/fuzz/src/test/resources/minimal")) {
            if (entry.path().filename() != "pre.ssz_snappy")
                continue;
            auto path = entry.path().parent_path();
            auto name = path.parent_path().parent_path().filename().string();
            check_state_case(Spec(true, name == "deposit" ? Fork::Electra : Fork::Fulu), path,
                             "teku_fuzz", name);
            ++count;
        }
        ensure(count == 13, "missing Teku fuzz cases");
    });
    test("Teku issue 2345", [&] {
        auto state = load<BeaconState>(minimal, teku / "fuzz/issue2345/state.ssz");
        auto slash = load<AttesterSlashing>(minimal, teku / "fuzz/issue2345/attester_slashing.ssz");
        Shared cache;
        Step step(minimal, state, cache);
        reject([&] {
            step.process_attester_slashing(slash);
            step.settle();
        });
    });
    test("Teku fork choice SSZ cache", [&] {
        auto cache = dir / "teku/fork-choice-tests/src/integration-test/resources/cache";
        load<BeaconState>(minimal, cache / "state_0.ssz");
        for (int i = 0; i < 68; ++i)
            load<SignedBeaconBlock>(minimal, cache / ("block_" + std::to_string(i) + ".ssz"));
        for (int i = 0; i < 32; ++i)
            load<Attestation>(minimal, cache / ("attestation_" + std::to_string(i) + ".ssz"));
    });
    test("Teku Sepolia 11411808", [&] {
        envelope(teku /
                     "datastructures/execution/sepolia-signed-execution-payload-envelope-11411808.ssz",
                 11411808);
    });
    test("Lodestar Sepolia 11451369", [&] {
        envelope(dir / "lodestar/packages/beacon-node/test/fixtures/gloas/"
                       "sepoliaExecutionPayloadEnvelope11451369.ssz",
                 11451369);
    });
    test("Ream Sepolia 9552074 to 9552076", [&] {
        ream(dir / "ream/testing/gossip-validation/tests/assets/sepolia",
             dir / "lighthouse/common/eth2_network_config/built_in_network_configs/sepolia/config.yaml");
    });
    const auto api = dir / "ream/testing/beacon-api/tests/assets";
    test("Ream Electra Beacon API block", [&] { ream_block(api / "block.json"); });
    test("Ream Fulu Beacon API state", [&] { ream_state(api / "state.json"); });
    Kzg kzg(".deps/c-kzg/src/trusted_setup.txt");
    test("Caplin Deneb blob service", [&] { caplin_blob(cl_dir, kzg); });
    const auto nethermind = dir / "nethermind/src/Nethermind";
    test("Nethermind Gloas fixtures", [&] { nethermind_gloas(nethermind); });
    test("Nethermind light client and proofs", [&] { nethermind_light(nethermind); });
    test("Nethermind Gnosis committee rollover", [&] { nethermind_gnosis(nethermind); });
    test("Nethermind message IDs", nethermind_gossip);
    test("Nethermind and Rattle topics and rotations", wire_topics);
    test("Teku and Lighthouse framing controls", wire_framing);
    test("Lodestar Snappy corpus and recorded messages",
         [&] { wire_lodestar(dir / "lodestar/packages/reqresp/test"); });
    test("Ethlambda gossip and request/response seeds",
         [&] { wire_ethlambda(dir / "ethlambda/fuzz/corpus"); });
    test("Lighthouse number encodings", [&] { lighthouse_numbers(dir); });
    test("Grandine Glamsterdam devnet 8 envelope", [&] { grandine_envelope(dir); });
    for (string name : {"Lodestar", "Teku", "Lighthouse"})
        test(name + " cell generation", [&] { cell_cases(dir, kzg, name); });
    test("Teku Fulu cell proofs", [&] {
        Spec s(false, Fork::Fulu);
        // This Teku devnet permitted ten blobs from the first epoch.
        s.epochs[usize(Fork::Electra)] = 0;
        s.blob_schedule = {{0, 10}};
        auto c = load<DataColumnSidecar>(s, teku / "logic/versions/fulu/helpers/sidecar.ssz");
        ensure(kzg.column(s, c, c.kzg_commitments.items()), "invalid column KZG proofs");
        c.index = (c.index + 1) % s.number_of_columns;
        ensure(!kzg.column(s, c, c.kzg_commitments.items()), "column accepted for another index");
    });
    test("Ethlambda EthLib custody and sampling", [&] {
        Spec s(false, Fork::Fulu);
        std::istringstream lines(text(dir / "ethlambda/soundness/ethlib_vectors.txt"));
        string line;
        usize checked = 0;
        while (std::getline(lines, line)) {
            std::istringstream row(line);
            string kind, part;
            row >> kind;
            if (kind != "custody_groups" && kind != "custody_columns" && kind != "sampling")
                continue;
            std::map<string, string> values;
            while (row >> part) {
                auto split = part.find('=');
                if (split != part.npos)
                    values[part.substr(0, split)] = part.substr(split + 1);
            }
            auto num = [&](string key) { return u64(std::stoull(values.at(key))); };
            auto run = [&]() -> std::vector<u64> {
                if (kind == "custody_columns")
                    return custody_columns(s, num("group"));
                // EthLib serializes the discovery node ID in network byte order.
                auto raw = unhex(values.at("node_id"));
                ensure(raw.size() == 32, "invalid EthLib node id");
                std::reverse(raw.begin(), raw.end());
                auto id = chunk(raw);
                if (kind == "custody_groups")
                    return custody_groups(s, id, num("count"));
                auto count = std::max(num("count"), s.samples_per_slot);
                auto groups = custody_groups(s, id, count);
                ensure(count == num("size"), "sampling size");
                std::vector<u64> result;
                for (auto g : groups)
                    extend(result, custody_columns(s, g));
                std::sort(result.begin(), result.end());
                return result;
            };
            if (values.contains("error"))
                reject(run);
            else {
                std::vector<u64> expected;
                std::istringstream items(values.at(kind == "custody_groups" ? "groups" : "columns"));
                while (std::getline(items, part, ','))
                    if (part != "-")
                        expected.push_back(std::stoull(part));
                ensure(run() == expected, "EthLib custody mismatch");
            }
            ++checked;
        }
        ensure(checked == 36, "missing EthLib fixtures");
    });
    test("Teku and Lodestar blob schedule digests", [&] {
        const std::array<u64, 10> epochs{100, 101, 150, 199, 200, 201, 250, 299, 300, 301};
        const std::array<const char *, 5> teku{"44a571e8", "1171afca", "427a30ab", "d5310ef1",
                                               "51d229f7"};
        const std::array<const char *, 5> lodestar{"df67557b", "8ab38b59", "d9b81438", "4ef32a62",
                                                   "ca100d64"};
        for (bool minimal : {true, false}) {
            Spec s(minimal, Fork::Fulu);
            s.epochs.fill(FAR_FUTURE);
            for (auto f : FORKS)
                if (f < Fork::Electra)
                    s.epochs[usize(f)] = 0;
            s.epochs[usize(Fork::Electra)] = 9;
            s.epochs[usize(Fork::Fulu)] = 100;
            s.blob_schedule = {{100, 100}, {150, 175}, {200, 200}, {250, 275}, {300, 300}};
            if (!minimal)
                s.blob_schedule.emplace_back(9, 9);
            for (usize i = 0; i < epochs.size(); ++i) {
                auto digest = fork_digest(s, epochs[i], {});
                ensure(hex(digest) == "0x" + string((minimal ? teku : lodestar)[i / 2]),
                       "wrong scheduled fork digest");
                ensure(digest_fork(s, digest, {}) == Fork::Fulu, "digest reverse lookup");
            }
        }
    });
    test("Teku, Lodestar and Prysm validator custody", [&] {
        const Spec s(false, Fork::Fulu);
        auto check = [&](u64 expected, std::vector<u64> values) {
            for (auto &v : values)
                v *= 1000000000;
            ensure(validator_custody_requirement(s, values) == expected, "validator custody count");
        };
        check(8, {31});
        check(8, {32});
        check(8, {32, 32, 33, 34, 33, 32, 32});
        check(15, std::vector<u64>(15, 32));
        check(9, std::vector<u64>(6, 48));
        check(8, {48, 48});
        check(128, {32, 48, 1024, 2048, 1024});
        check(128, {2048, 2048});
        for (usize count : {0, 2, 9, 10, 100, 128, 129, 1000})
            check(std::clamp<usize>(count, 8, 128), std::vector<u64>(count, 32));
    });
    test("Ream inclusion and KZG",
         [&] { blob(dir / "ream/crates/common/consensus/beacon/assets/blob_sidecar.ssz_snappy", kzg); });
    test("Lambda storage SSZ and invalid network index", [&] {
        Spec s(false, Fork::Deneb);
        auto b = load<BlobSidecar>(
            s, dir / "lambda_ethereum_consensus/test/fixtures/blobs/blob_sidecar.ssz_snappy");
        ensure(b.index >= s.max_blob_commitments_per_block && !blob_included(s, b),
               "invalid sidecar index accepted");
    });
    test("Nimbus light client",
         [&] { nimbus(dir / "nimbus-eth2/beacon_chain/libnimbus_lc/test_files", genesis); });
    auto bundles = dir / "lighthouse/beacon_node/execution_layer/src/test_utils/fixtures/mainnet";
    auto lh = dir / "lighthouse/beacon_node/beacon_chain/src/test_utils/fixtures";
    test("Lighthouse Fulu",
         [&] { lighthouse(lh / "test_data_column_sidecars.ssz", Fork::Fulu, kzg, bundles); });
    test("Lighthouse Gloas",
         [&] { lighthouse(lh / "test_data_column_sidecars_gloas.ssz", Fork::Gloas, kzg, bundles); });
    const auto erigon = dir / "erigon/cl/antiquary/tests/test_data";
    for (string name : {"attestation", "missed_slot_payload_availability"})
        test("Caplin Gloas " + name, [&] {
            auto p = erigon / "gloas" / name;
            Spec s(false, Fork::Gloas);
            for (auto f : FORKS)
                s.epochs[usize(f)] = f <= Fork::Gloas ? 0 : FAR_FUTURE;
            auto state = load<BeaconState>(s, p / "pre.ssz_snappy");
            Shared cache;
            Step step(s, state, cache);
            for (auto file : {"blocks_0.ssz_snappy", "blocks_1.ssz_snappy"})
                step.apply(load<SignedBeaconBlock>(s, p / file));
        });
    for (auto path :
         {"phase0", "bellatrix", "capella", "electra", "gloas/builder_payment_after_missed_epochs",
          "gloas/empty_epoch_transition", "gloas/finality_no_updates_at_genesis",
          "gloas/normal_transition", "gloas/transition_missing_first_post_block",
          "gloas/transition_only_blocks_post_fork"})
        test(std::string("Caplin ") + path, [&] {
            auto p = erigon / path;
            auto fork = parse_fork(fs::path(path).begin()->string());
            auto meta = text(p / "meta.yaml");
            if (meta.find("fork_epoch:") != meta.npos)
                legacy_caplin(p);
            else
                check_state_case(Spec(false, fork), p, "sanity", "blocks");
        });
    if (trace_files)
        for (const auto &file : inputs)
            std::cout << "READ " << file.lexically_relative(dir).generic_string() << "\n";
    std::cout << ok << " passed, " << failed << " failed\n";
    return failed != 0;
}
