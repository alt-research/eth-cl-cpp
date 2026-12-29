// SPDX-License-Identifier: GPL-3.0-only
// Parse bytes directly from Teku's benchmark streams and Caplin's test data.
#include "cl/node.hpp"
#include "cl/kzg.hpp"
#include "cl/fork_choice.hpp"
#include <zlib.h>
#include <map>
using namespace cl;
using std::string;
namespace {
Buffer inflate_archive(const fs::path &path, bool truncated) {
    auto raw = read_file(path);
    Buffer out(32 * 1024 * 1024);
    z_stream z{};
    z.next_in = raw.data();
    z.avail_in = raw.size();
    z.next_out = out.data();
    z.avail_out = out.size();
    ensure(inflateInit2(&z, MAX_WBITS + 16) == Z_OK, "cannot initialize gzip decoder");
    const int result = inflate(&z, Z_FINISH);
    const auto left = z.avail_in;
    const auto size = z.total_out;
    ensure(inflateEnd(&z) == Z_OK, "cannot release gzip decoder");
    if (truncated) {
        // Upstream's 1.8M file ends part way through an SSZ record. Never
        // pass the prefix to the normal block decoder as a complete stream.
        ensure(result == Z_BUF_ERROR && left == 0 && size == 54183, "expected truncated Teku archive");
        return {};
    }
    ensure(result == Z_STREAM_END && !left, "bad Teku gzip archive");
    out.resize(size);
    return out;
}
View take(View &in, usize n) {
    ensure(n <= in.size(), "truncated benchmark stream");
    auto part = in.first(n);
    in = in.subspan(n);
    return part;
}
usize big(View &in, usize n) {
    usize v = 0;
    for (auto b : take(in, n))
        v = (v << 8) | b;
    return v;
}
void benchmark(const fs::path &file, Fork fork, usize count) {
    const auto raw = inflate_archive(file, false);
    // Java ObjectOutputStream primitive block data only. Reject object tags.
    View input(raw);
    ensure(big(input, 4) == 0xaced0005, "wrong stream header");
    Buffer data;
    data.reserve(input.size());
    while (!input.empty()) {
        const auto tag = big(input, 1);
        ensure(tag == 0x77 || tag == 0x7a, "unexpected stream tag");
        const auto len = big(input, tag == 0x77 ? 1 : 4);
        auto part = take(input, len);
        data.insert(data.end(), part.begin(), part.end());
    }
    Spec s(false, fork);
    View records(data);
    Root parent{};
    for (usize slot = 1; slot <= count; ++slot) {
        const auto len = big(records, 4);
        const auto encoded = take(records, len);
        auto b = decode<SignedBeaconBlock>(s, encoded);
        ensure(std::ranges::equal(encode(s, b), encoded), "benchmark block SSZ");
        ensure(b.message.slot == slot, "benchmark block slot");
        ensure(slot == 1 || b.message.parent_root == parent, "benchmark block parent");
        parent = hash_tree_root(s, b.message);
    }
    ensure(records.empty(), "extra benchmark blocks");
}
template <class T> T fixture(const Spec &s, const fs::path &p) {
    auto raw = read_file(p);
    auto obj = decode<T>(s, raw);
    ensure(encode(s, obj) == raw, "archive round trip");
    return obj;
}
void genesis(Spec s, const fs::path &p) {
    auto state = fixture<BeaconState>(s, p);
    // Genesis retains the Phase0 list root across the Gloas upgrade to
    // progressive lists, including networks that activate Gloas at slot 0.
    ensure(state.slot == 0 &&
               state.genesis_validators_root == hash_tree_root(s.at(Fork::Phase0), state.validators),
           "genesis registry");
    if (s.fork == Fork::Gloas) {
        auto anchor = zero<BeaconBlock>(s);
        anchor.state_root = hash_tree_root(s, state);
        anchor.body.signed_execution_payload_bid.message = state.latest_execution_payload_bid;
        auto root = hash_tree_root(s, anchor);
        ensure(root == latest_root(s, state, anchor.state_root), "Gloas genesis anchor");
        Shared cache;
        Step step(s, state, cache);
        step.process_slots(1);
        ensure(state.block_roots[0] == root, "Gloas first slot anchor");
    }
}
} // namespace
void teku_benchmarks(const fs::path &root) {
    auto p = root / "testFixtures/resources/blocks";
    benchmark(p / "blocks_1Epochs_32BlocksPerEpoch_256Validators.ssz.gz", Fork::Altair, 32);
    benchmark(p / "blocks_3Epochs_32BlocksPerEpoch_1500000Validators.ssz.gz", Fork::Altair, 96);
    benchmark(p / "blocks_epoch_32_validators_32768.ssz.gz", Fork::Altair, 1600);
    benchmark(p / "blocks_epoch_32_validators_400000.ssz.gz", Fork::Altair, 1600);
    benchmark(root / "jmh/resources/snappy/beacon-blocks-deneb.ssz.gz", Fork::Deneb, 40);
}
void teku_truncated(const fs::path &root) {
    inflate_archive(
        root / "testFixtures/resources/blocks/blocks_1Epochs_32BlocksPerEpoch_1800000Validators.ssz.gz",
        true);
}
void teku_transition(const fs::path &dir) {
    Spec s(false, Fork::Phase0);
    auto state = fixture<BeaconState>(s, dir / "state-from-slot-7.ssz");
    Shared cache;
    Step step(s, state, cache);
    for (auto i : {8, 9, 10})
        step.apply(fixture<SignedBeaconBlock>(s, dir / ("block-" + std::to_string(i) + ".ssz")));
    ensure(encode(s, state) == read_file(dir / "state-from-slot-10.ssz"), "Teku final state");
}
void teku_genesis(const fs::path &dir) {
    auto p = dir / "networks/src/main/resources/tech/pegasys/teku/networks";
    Spec s;
    s.slots_per_epoch = 16;
    for (auto name : {"chiado-genesis.ssz", "gnosis-genesis.ssz"})
        genesis(s, p / name);
    genesis(Spec(false, Fork::Bellatrix), p / "lukso-genesis.ssz");
    genesis(Spec(true, Fork::Gloas), dir / "spec/src/test/resources/tech/pegasys/teku/spec/"
                                           "datastructures/state/gloas-genesis-minimal.ssz");
}
void prysm_genesis(const fs::path &dir) {
    auto p = dir / "beacon-chain/db/kv/testdata";
    genesis(Spec{}, p / "altona.genesis.ssz");
    genesis(Spec(false, Fork::Capella), p / "capella_genesis.ssz");
    ensure(unsnappy(read_file(dir / "genesis/internal/embedded/mainnet.ssz.snappy")) ==
               read_file(p / "mainnet.genesis.ssz"),
           "Prysm embedded genesis");
}
void caplin_epoch(const fs::path &root) {
    auto dir = root / "transition/impl/eth2/statechange/test_data/epoch_processing";
    const Spec s(false, Fork::Bellatrix);
    auto pair = [&](string name, void (Step::*run)(), string pre = "_state_test",
                    string post = "_expected_test") {
        try {
            auto state = fixture<BeaconState>(s, dir / (name + pre + ".ssz_snappy"));
            auto expected = read_file(dir / (name + post + ".ssz_snappy"));
            Shared cache;
            Step step(s, state, cache);
            (step.*run)();
            step.settle();
            ensure(encode(s, state) == expected, "different post-state SSZ");
            ensure(step.state_root() == hash_tree_root(s, decode<BeaconState>(s, expected)),
                   "different post-state root");
        } catch (const std::exception &e) {
            throw std::runtime_error(name + " " + e.what());
        }
    };
    pair("effective_balances", &Step::process_effective_balance_updates, "_test_state", "_expected");
    pair("registry_updates", &Step::process_registry_updates, "_test_state", "_test_expected");
    pair("rewards_penalty", &Step::process_rewards_and_penalties, "_test_state", "_test_expected");
    pair("eth1_data_reset", &Step::process_eth1_data_reset);
    pair("historical_roots", &Step::process_historical_update);
    pair("inactivity_scores", &Step::process_inactivity_updates);
    pair("justification_and_finality", &Step::process_justification_and_finalization);
    pair("participation_flag_updates", &Step::process_participation_flag_updates);
    pair("randao_mixes_reset", &Step::process_randao_mixes_reset);
    pair("slashings_reset", &Step::process_slashings_reset);
    pair("slashings", &Step::process_slashings);
}
// These two archived Deneb states have an extra 16 bytes between the
// fixed header and extra_data. Check strict SSZ rejection first. In this
// adapter only, reproduce Caplin's treatment of the skipped bytes.
static BeaconState caplin_deneb(const Spec &s, const fs::path &p) {
    auto raw = read_file(p);
    bool rejected = false;
    try {
        (void)decode<BeaconState>(s, raw);
    } catch (const Invalid &e) {
        rejected = std::string_view(e.what()) == "noncanonical SSZ head";
    }
    ensure(rejected, "noncanonical Deneb header accepted");
    auto offset = [&](usize pos, usize old = 0, usize next = 0) {
        ensure(pos + 4 <= raw.size(), "missing offset");
        usize n = 0;
        for (usize i = 0; i < 4; ++i)
            n |= usize(raw[pos + i]) << (8 * i);
        if (old) {
            ensure(n == old, "unexpected archive offset");
            for (usize i = 0; i < 4; ++i)
                raw[pos + i] = u8(next >> (8 * i));
        }
        return n;
    };
    const auto fixed = offset(176 + 64 * 8192);
    ensure(fixed == 2736653, "wrong Deneb state schema");
    const auto header = offset(fixed - 24);
    const auto summaries = offset(fixed - 4);
    ensure(header + 600 <= summaries && summaries <= raw.size(), "wrong header layout");
    offset(header + 436, 600, 584);
    offset(fixed - 4, summaries, summaries - 16);
    raw.erase(raw.begin() + header + 584, raw.begin() + header + 600);
    auto state = decode<BeaconState>(s, raw);
    ensure(encode(s, state) == raw, "normalized Deneb SSZ");
    return state;
}
void caplin_roots(const fs::path &root) {
    auto check = [&](Fork f, string dir, string expected) {
        Spec s(false, f);
        auto p = root / dir / "testdata/serialized.ssz_snappy";
        auto state = f == Fork::Deneb ? caplin_deneb(s, p) : fixture<BeaconState>(s, p);
        ensure(hex(hash_tree_root(s, state)) == expected, "Caplin state hash");
    };
    check(Fork::Capella, "ssz", "0x36eb1bb5b4616f9d5046b2a719a8c4217f3dc40c1b7dff7abcc55c47f142a78b");
    check(Fork::Deneb, "merkle_tree",
          "0x9f684cf34c4ac8eb9056051f93498c552b59de6b0977c453ee099be68e58d90c");
    auto core = root / "phase1/core/state";
    caplin_deneb(Spec(false, Fork::Deneb), core / "raw/testdata/state.ssz_snappy");
    fixture<BeaconState>(Spec(false, Fork::Phase0), core / "tests/phase0.ssz_snappy");
    fixture<BeaconState>(Spec(false, Fork::Capella), core / "tests/capella.ssz_snappy");
}
void caplin_storage(const fs::path &root) {
    auto dir = root / "persistence/format/snapshot_format/test_data";
    for (auto f : {Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb})
        fixture<SignedBeaconBlock>(Spec(false, f), dir / (string(names[usize(f)]) + ".ssz_snappy"));
    ensure(read_file(dir / "capella.ssz_snappy") ==
               read_file(root / "persistence/test_data/test_block.ssz_snappy"),
           "Caplin snapshot mismatch");
    Spec gnosis(false, Fork::Deneb);
    gnosis.slots_per_epoch = 16;
    gnosis.max_withdrawals_per_payload = 8;
    auto b = fixture<SignedBeaconBlock>(gnosis, root / "cltypes/testdata/block_test_gnosis_deneb.ssz");
    ensure(b.message.slot == 14447822, "Gnosis slot");
}
void caplin_block(const fs::path &root) {
    Spec s(false, Fork::Capella);
    auto dir = root / "transition/impl/eth2/statechange/test_data/block_processing";
    auto state = fixture<BeaconState>(s, dir / "capella_state.ssz_snappy");
    auto block = fixture<SignedBeaconBlock>(s, dir / "capella_block.ssz_snappy");
    Shared cache;
    Step step(s, state, cache);
    step.process_slots(block.message.slot);
    auto copy = state;
    step.apply(block);
    block.message.body.execution_payload.withdrawals.push_back(Withdrawal{.amount = 1});
    Shared other;
    Step invalid(s, copy, other);
    try {
        invalid.process_block(block.message);
    } catch (const Invalid &e) {
        if (std::string_view(e.what()) == "a payload has the wrong withdrawals")
            return;
        throw;
    }
    throw Invalid("Caplin extra withdrawal accepted");
}
void caplin_blob(const fs::path &root, const Kzg &kzg) {
    Spec s(false, Fork::Deneb);
    auto dir = root / "phase1/network/services/test_data";
    auto state = fixture<BeaconState>(s, dir / "blob_sidecar_service_state.ssz_snappy");
    auto block = fixture<SignedBeaconBlock>(s, dir / "blob_sidecar_service_block.ssz_snappy");
    ensure(latest_root(s, state, hash_tree_root(s, state)) == block.message.parent_root,
           "Caplin blob anchor");
    BlobSidecar data;
    data.blob.replace(read_file(dir / "blob_sidecar_service_blob.ssz_snappy"));
    data.kzg_commitment = block.message.body.blob_kzg_commitments.at(0);
    const auto proof = unhex("b5a64254a75a8dd4e5fde529e2f657de268fcb9eedff43363c946f40bbf36ef16ee13a8905"
                             "04a7a8c4f689085146ad51");
    std::copy(proof.begin(), proof.end(), data.kzg_proof.begin());
    ensure(kzg.blob(data), "Caplin service blob proof");
    data.kzg_proof[0] ^= 1;
    ensure(!kzg.blob(data), "Caplin altered blob proof");
}
void caplin_fork(const fs::path &root, bool altair) {
    Spec s(false, altair ? Fork::Altair : Fork::Phase0);
    const auto dir = root / "phase1/forkchoice" / (altair ? "test_data" : "fork_graph/test_data");
    auto state = fixture<BeaconState>(s, dir / "anchor_state.ssz_snappy");
    auto anchor = zero<BeaconBlock>(s);
    anchor.state_root = hash_tree_root(s, state);
    ForkChoice store(s, std::move(state), anchor);
    std::map<u64, SignedBeaconBlock> blocks;
    Attestation vote;
    for (auto &item : fs::directory_iterator(dir)) {
        auto file = item.path().filename().string();
        if (file.starts_with("block_")) {
            auto b = fixture<SignedBeaconBlock>(s, item.path());
            ensure(file == "block_" + hex(hash_tree_root(s, b)) + ".ssz_snappy",
                   "Caplin signed block filename");
            ensure(blocks.emplace(b.message.slot, std::move(b)).second, "duplicate Caplin slot");
        }
        if (file.starts_with("attestation_")) {
            vote = fixture<Attestation>(s, item.path());
            ensure(file == "attestation_" + hex(hash_tree_root(s, vote)) + ".ssz_snappy",
                   "Caplin attestation filename");
        }
    }
    auto advance = [&](u64 slot) {
        store.tick(store.genesis_ms() + s.slot_duration_ms * slot);
        store.block(blocks.at(slot), true, {});
        ensure(store.head().root == hash_tree_root(s, blocks.at(slot).message), "Caplin head");
    };
    advance(1);
    if (!altair) {
        advance(33);
        return;
    }
    ensure(hex(store.boost_root()) ==
               "0xc9bd7bcb6dfa49dc4e5a67ca75e89062c36b5c300bc25a1b31db4e1a89306071",
           "Caplin first boost");
    advance(3);
    store.block(blocks.at(2), true, {});
    ensure(hex(store.boost_root()) ==
                   "0x744cc484f6503462f0f3a5981d956bf4fcb3e57ab8687ed006467e05049ee033" &&
               store.head().root == store.boost_root(),
           "Caplin head after late block");
    store.attest(vote);
}
