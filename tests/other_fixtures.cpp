// SPDX-License-Identifier: GPL-3.0-only
// Adapted from eth-cl-rattle tests/others_chain. Fixture paths refer to the
// revisions in tools/references.tsv.
#include "cl/execution.hpp"
#include "cl/kzg.hpp"
#include "cl/light.hpp"
#include "fixtures.hpp"
using namespace cl;
using namespace cl::fixtures;
void lighthouse_numbers(const fs::path &dir) {
    auto file = yaml(dir / "lighthouse/consensus/int_to_bytes/src/specs/test_vector_int_to_bytes.yml");
    auto &rows = file.at("test_cases");
    ensure(rows.size() == 152, "missing number encodings");
    Spec s;
    for (auto &row : rows) {
        auto n = num(row.at("int")), size = num(row.at("byte_length"));
        ensure(size <= 96, "wrong number size");
        auto b = size == 1   ? encode(s, u8(n))
                 : size == 2 ? encode(s, u16(n))
                 : size == 4 ? encode(s, u32(n))
                             : encode(s, n);
        b.resize(size);
        ensure(hex(b) == row.at("bytes").get<string>(), "integer encoding");
    }
}
void grandine_envelope(const fs::path &dir) {
    auto file = J::parse(text(
        dir / "grandine/execution_engine/src/fixtures/glamsterdam_devnet_8_slot_653401_envelope.json"));
    auto &payload = file.at("payload");
    Spec s(false, Fork::Gloas);
    NewPayloadRequest req;
    req.parent_beacon_block_root = fixed(file.at("parent_beacon_block_root"));
    auto &p = req.execution_payload;
    p.parent_hash = fixed(payload.at("parent_hash"));
    p.fee_recipient = fixed<20>(payload.at("fee_recipient"));
    p.state_root = fixed(payload.at("state_root"));
    p.receipts_root = fixed(payload.at("receipts_root"));
    p.logs_bloom = fixed<256>(payload.at("logs_bloom"));
    p.prev_randao = fixed(payload.at("prev_randao"));
    p.block_number = num(payload.at("block_number"));
    p.gas_limit = num(payload.at("gas_limit"));
    p.gas_used = num(payload.at("gas_used"));
    p.timestamp = num(payload.at("timestamp"));
    p.extra_data = unhex(payload.at("extra_data").get<string>());
    p.base_fee_per_gas = number_chunk(num(payload.at("base_fee_per_gas")));
    p.block_hash = fixed(payload.at("block_hash"));
    p.blob_gas_used = num(payload.at("blob_gas_used"));
    p.excess_blob_gas = num(payload.at("excess_blob_gas"));
    p.block_access_list = unhex(payload.at("block_access_list").get<string>());
    p.slot_number = num(payload.at("slot_number"));
    for (auto &tx : payload.at("transactions"))
        p.transactions.push_back(unhex(tx.get<string>()));
    for (auto &w : payload.at("withdrawals"))
        p.withdrawals.push_back({num(w.at("index")), num(w.at("validator_index")),
                                 fixed<20>(w.at("address")), num(w.at("amount"))});
    auto &e = file.at("execution_requests");
    for (auto kind : {"deposits", "withdrawals", "consolidations", "builder_exits"})
        ensure(e.at(kind).empty(), "unexpected requests");
    for (auto &b : e.at("builder_deposits"))
        req.execution_requests.builder_deposits.push_back(
            {fixed<48>(b.at("pubkey")), fixed(b.at("withdrawal_credentials")), num(b.at("amount")),
             fixed<96>(b.at("signature"))});
    std::vector<View> txs;
    for (auto &tx : p.transactions)
        txs.emplace_back(tx.items());
    ensure(hex(ordered_root(txs)) ==
               "0xcf87a52162bfd02ce9a9938739ac68925ae017e997e18cb84bb31e81f7c76e22",
           "wrong transactions root");
    Buffer hashes;
    for (auto &r : encoded_requests(s, req.execution_requests))
        append(hashes, sha256(r));
    ensure(hex(sha256(hashes)) == "0x737e865b174797788efa7ec0fadb0e25e5bc2e01877ba5db18cc87ab083dbdc5",
           "wrong requests hash");
    ensure(p.slot_number == 653401 && execution_hash(s, req) == p.block_hash, "Grandine header hash");
    ++p.slot_number;
    ensure(execution_hash(s, req) != p.block_hash, "uncommitted slot");
}
void cell_cases(const fs::path &dir, const Kzg &kzg, const string &name) {
    auto compute = [&](View blob) {
        auto result = kzg.extend_blob(blob);
        auto cells = kzg.extend_blob(blob, false);
        ensure(result.cells.size() == 128 && result.proofs.size() == 128 &&
                   result.cells == cells.cells && result.commitment == cells.commitment &&
                   cells.proofs.empty(),
               "incorrect extension");
        return result;
    };
    auto check = [&](const J &raw, const J &cells, const J *proofs) {
        auto result = compute(unhex(raw.get<string>()));
        ensure(cells.size() == 128 && (!proofs || proofs->size() == 128), "bad cell count");
        for (usize i = 0; i < 128; ++i) {
            ensure(result.cells[i].items() == unhex(cells.at(i).get<string>()), "cell mismatch");
            if (proofs)
                ensure(result.proofs[i] == fixed<48>(proofs->at(i)), "cell proof mismatch");
        }
    };
    if (name == "Lodestar") {
        auto base = dir / "lodestar/packages/beacon-node/test/fixtures/blobsAndCells";
        for (int i = 0; i < 6; ++i) {
            auto row = yaml(base / (std::to_string(i) + ".yaml"));
            auto &out = row.at("output");
            check(row.at("input").at("blob"), out.at(0), &out.at(1));
        }
    } else if (name == "Teku") {
        auto rows = J::parse(text(dir / "teku/storage/src/test/resources/tech/pegasys/teku/storage/"
                                        "client/valid_blobs_and_cells.json"));
        ensure(rows.size() == 2, "missing Teku blobs");
        for (auto &row : rows)
            check(row.at("blob"), row.at("cells"), nullptr);
    } else {
        auto base = dir / "lighthouse/beacon_node/execution_layer/src/test_utils/fixtures/mainnet";
        auto v1 = read_file(base / "test_blobs_bundle.ssz");
        auto v2 = read_file(base / "test_blobs_bundle_v2.ssz");
        auto cells = read_file(base / "test_blobs_bundle_v2_cells.ssz");
        ensure(v1.size() == 108 + 131072 && v2.size() == 60 + 128 * 48 + 131072 &&
                   cells.size() == 128 * 2048,
               "bundle length");
        BlobSidecar sidecar;
        std::copy_n(v1.begin() + 12, 48, sidecar.kzg_commitment.begin());
        std::copy_n(v1.begin() + 60, 48, sidecar.kzg_proof.begin());
        sidecar.blob = Buffer(v1.begin() + 108, v1.end());
        ensure(kzg.blob(sidecar) && compute(sidecar.blob.items()).commitment == sidecar.kzg_commitment,
               "Deneb bundle");
        auto result = compute(View(v2).last(131072));
        ensure(std::ranges::equal(result.commitment, View(v2).subspan(12, 48)), "Fulu commitment");
        for (usize i = 0; i < 128; ++i)
            ensure(std::ranges::equal(result.cells[i].items(), View(cells).subspan(2048 * i, 2048)) &&
                       std::ranges::equal(result.proofs[i], View(v2).subspan(60 + 48 * i, 48)),
                   "Fulu bundle");
    }
}
namespace {
template <class T> T canonical(const Spec &s, const fs::path &path, const Root &root) {
    auto bytes = read_file(path);
    auto item = decode<T>(s, bytes);
    ensure(encode(s, item) == bytes && hash_tree_root(s, item) == root, "SSZ or root mismatch");
    return item;
}
} // namespace
void nethermind_gloas(const fs::path &base) {
    // Expected values from Nethermind.BeaconChain.Test/Types/GloasContainerTests.cs
    Spec s(false, Fork::Gloas);
    auto path = [&](const string &name) {
        return base / "Nethermind.BeaconChain.Test/Fixtures/Gloas" / name / "serialized.ssz_snappy";
    };
    canonical<SignedExecutionPayloadBid>(
        s, path("SignedExecutionPayloadBid/case_3"),
        fixed("0x0e731d14cea238f3dca8c9b1da6a20a6fcef9b4c37a5a076197e4425d9b8c3e3"));
    canonical<ExecutionPayloadEnvelope>(
        s, path("ExecutionPayloadEnvelope/case_5"),
        fixed("0x09caa6a2dec1567e36ae944ae3c9fc3576486408c7e9e10b7f255c48d753b1a5"));
    canonical<SignedExecutionPayloadEnvelope>(
        s, path("SignedExecutionPayloadEnvelope/case_14"),
        fixed("0x1a363c68f62d0ab7077f116b74ad68e10bcfafad03e6fccc438a27c08a83ace7"));
    canonical<PayloadAttestation>(
        s, path("PayloadAttestation/case_2"),
        fixed("0xe77c4e19bf83c95dabd72815a4e56b150f177fac2349caa7356416c3989e26ce"));
    canonical<IndexedPayloadAttestation>(
        s, path("IndexedPayloadAttestation/case_4"),
        fixed("0x12cc133cdb17b32ac8a9c0a0faaa06b2a49d685ba98c8b929350c3bc7c657f9e"));
}
void nethermind_light(const fs::path &base) {
    auto d = base / "Nethermind.LightClient.Test/TestData";
    auto dir = d / "ConsensusSpec";
    auto cases = J::parse(text(dir / "expected.json"));
    for (string fork : {"electra", "fulu", "gloas"}) {
        Spec s(false, parse_fork(fork));
        for (string type : {"bootstrap", "update", "finality", "optimistic"}) {
            auto path = dir / fork / (type + ".ssz_snappy");
            auto &expected = cases.at(fork + "/" + type);
            auto &beacon = expected.at("beacon");
            Root root = fixed(expected.at("root"));
            LightClientHeader h;
            auto check = [&](const auto &u) {
                ensure(u.signature_slot == num(expected.at("signature_slot")), "signature slot");
                h = u.attested_header;
            };
            if (type == "bootstrap")
                h = canonical<LightClientBootstrap>(s, path, root).header;
            else if (type == "update")
                check(canonical<LightClientUpdate>(s, path, root));
            else if (type == "finality")
                check(canonical<LightClientFinalityUpdate>(s, path, root));
            else
                check(canonical<LightClientOptimisticUpdate>(s, path, root));
            ensure(h.beacon.slot == num(beacon.at("slot")) &&
                       h.beacon.proposer_index == num(beacon.at("proposer_index")) &&
                       h.beacon.parent_root == fixed(beacon.at("parent_root")) &&
                       h.beacon.state_root == fixed(beacon.at("state_root")) &&
                       h.beacon.body_root == fixed(beacon.at("body_root")) &&
                       (s.has(Fork::Gloas) ? h.execution_block_hash : h.execution.block_hash) ==
                           fixed(expected.at("execution_block_hash")),
                   "header fields");
        }
    }
    Spec s(false, Fork::Electra);
    auto state = decode<BeaconState>(s, read_file(d / "Electra/BeaconState.ssz_snappy"));
    auto root = hash_tree_root(s, state);
    for (auto [field, name] :
         {std::pair{20, "finality_root"}, {22, "current_sync_committee"}, {23, "next_sync_committee"}}) {
        auto row = J::parse(text(d / "Electra" / (string(name) + "_merkle_proof.json")));
        auto proof = state_proof(s, state, field);
        MerkleBranch branch;
        for (auto &node : row.at("branch"))
            branch.push_back(fixed(node));
        ensure(proof.index == row.at("generalizedIndex").get<u64>() &&
                   proof.leaf == fixed(row.at("leaf")) && proof.branch == branch && proof.verifies(root),
               "state proof mismatch");
    }
}
void nethermind_gnosis(const fs::path &base) {
    auto d = base / "Nethermind.BeaconChain.Gnosis.Test/TestData/LightClient";
    auto expected = J::parse(text(d / "expected.json"));
    // Only the Fulu period containing the capture, using the Gnosis settings
    // from Nethermind.BeaconChain/Spec/{Presets,BeaconNetwork.Gnosis}.cs.
    Spec s(false, Fork::Fulu);
    s.slots_per_epoch = 16;
    s.epochs_per_sync_committee_period = 512;
    s.epochs.fill(FAR_FUTURE);
    for (auto f : FORKS)
        if (f <= Fork::Fulu) {
            s.epochs[usize(f)] = 0;
            s.versions[usize(f)] = {u8(f), 0, 0, 100};
        }
    Root genesis = fixed("0xf5dcb5564e829aab27264b9becd5dfaa017085611224cb3036f573368dbb9d47");
    auto bootstrap = decode<LightClientBootstrap>(s, read_file(d / "bootstrap.ssz"));
    LightStore store(s, genesis, fixed(expected.at("checkpoint")), bootstrap);
    auto update = decode<LightClientUpdate>(s, read_file(d / "update.ssz"));
    auto final = decode<LightClientFinalityUpdate>(s, read_file(d / "finality.ssz"));
    ensure(update.signature_slot == expected.at("update_signature_slot").get<u64>() &&
               hash_tree_root(s, update.attested_header.beacon) ==
                   fixed(expected.at("update_attested_root")) &&
               hash_tree_root(s, update.finalized_header.beacon) ==
                   fixed(expected.at("update_finalized_root")),
           "older update mismatch");
    store.apply(s.fork, update, final.signature_slot);
    ensure(store.finalized().beacon == bootstrap.header.beacon, "rollback to stale header");
    auto next = zero<LightClientUpdate>(s);
    next.attested_header = final.attested_header;
    next.finalized_header = final.finalized_header;
    next.finality_branch = final.finality_branch;
    next.sync_aggregate = final.sync_aggregate;
    next.signature_slot = final.signature_slot;
    store.apply(s.fork, next, final.signature_slot);
    ensure(hash_tree_root(s, store.finalized().beacon) == fixed(expected.at("finalized_root")) &&
               hash_tree_root(s, store.optimistic().beacon) == fixed(expected.at("attested_root")) &&
               store.finalized().execution == hash_tree_root(s, final.finalized_header.execution) &&
               store.optimistic().execution == hash_tree_root(s, final.attested_header.execution) &&
               final.finalized_header.execution.block_hash ==
                   fixed(expected.at("finalized_execution_hash")) &&
               final.attested_header.execution.block_hash ==
                   fixed(expected.at("attested_execution_hash")) &&
               final.finalized_header.execution.state_root ==
                   fixed(expected.at("finalized_execution_state_root")) &&
               final.attested_header.execution.state_root ==
                   fixed(expected.at("attested_execution_state_root")),
           "Gnosis rollover");
}
// Compare the built-in settings to the ten scheduled fork presets and the
// two network files. Standalone experimental EIP presets are separate.
void preset_defaults(const fs::path &dir) {
    for (string name : {"mainnet", "minimal"}) {
        Spec expected(name == "minimal");
        auto config = dir / "configs" / (name + ".yaml");
        auto loaded = read_network(text(config));
        if (loaded != expected) {
            auto mapping = yaml(config);
            for (auto &[key, v] : mapping.items()) {
                auto k = key;
                for (auto &c : k)
                    c = char(std::tolower(static_cast<unsigned char>(c)));
                auto check = expected;
                if (check.set(k, 0) && check.set(k, num(v)) && check != expected)
                    throw std::runtime_error(name + " mismatched " + key);
            }
            throw std::runtime_error(name + " network settings mismatch");
        }
        auto s = expected;
        usize total = 0;
        for (auto f : FORKS) {
            auto file = dir / "presets" / name / (string(names[usize(f)]) + ".yaml");
            auto fields = yaml(file);
            for (auto &[key, v] : fields.items()) {
                auto k = key;
                for (auto &c : k)
                    c = char(std::tolower(static_cast<unsigned char>(c)));
                auto check = expected;
                if (!check.set(k, num(v)) || check != expected)
                    throw std::runtime_error(name + " mismatched preset " + key);
                ++total;
            }
            configure(s, file);
            ensure(s == expected, "preset changes defaults");
        }
        std::cout << name << " preset fields " << total << "\n";
        ensure(total == 87, "missing preset settings");
    }
}
