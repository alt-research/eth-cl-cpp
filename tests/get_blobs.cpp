// SPDX-License-Identifier: GPL-3.0-only
// Test-only, disposable Engine servers on loopback. No CL signing.
#include "cl/get_blobs.hpp"
#include "cl/recover_columns.hpp"
#include <iostream>
using namespace cl;
namespace {
using V = BlobMethod;
using Json = nlohmann::json;
Spec spec(Fork f) {
    Spec s(false, f);
    for (auto fork : FORKS)
        s.epochs[usize(fork)] = fork <= f ? 0 : FAR_FUTURE;
    s.deposit_chain_id = 31337;
    return s;
}
Options local(std::string port, const fs::path &jwt) {
    ensure(!port.empty() && port.size() <= 5 && port.find_first_not_of("0123456789") == port.npos,
           "invalid loopback port");
    Options o;
    o.engine = "http://127.0.0.1:" + port;
    o.secret = jwt;
    return o;
}
template <class F> void reject(const char *text, F run) {
    try {
        run();
    } catch (const std::exception &e) {
        if (std::string_view(e.what()).find(text) == std::string_view::npos)
            throw;
        return;
    }
    throw Invalid("accepted bad pool reply");
}
// The execution fixture has no matching consensus network. Use a synthetic
// block association here and compare all recovered data to the public inputs.
BeaconBlock block_for(const Spec &s, std::vector<Pubkey> keys) {
    auto block = zero<BeaconBlock>(s);
    block.slot = 1;
    auto &bid = block.body.signed_execution_payload_bid.message;
    bid.slot = 1;
    bid.block_hash = {1};
    bid.builder_index = SELF_BUILD;
    bid.blob_kzg_commitments = std::move(keys);
    return block;
}
void exercise(int argc, char **argv) {
    ensure(argc == 8, "get-blobs-test SETUP FIXTURE OLD_PORT OLD_JWT NEW_PORT NEW_JWT MOCK_PORT");
    set_threads(4);
    Kzg kzg(argv[1]);
    const auto fixture = Json::parse(text(argv[2]));
    Buffer raw(131072);
    for (usize i = 31; i < raw.size(); i += 32)
        raw[i] = u8(i * 19);
    auto key = kzg.extend_blob(raw, false).commitment;
    ensure(hex(key) == fixture.at("commitment").get<std::string>(), "unexpected blob fixture");
    const std::array<Pubkey, 1> single{key};
    const std::array mixed{key, Pubkey{0xc0}, key};
    const std::array<u64, 3> ids{127, 0, 3};
    const auto deneb = spec(Fork::Deneb), fulu = spec(Fork::Fulu), izar = spec(Fork::Izar);
    BlobPool old(local(argv[3], argv[4]));
    auto v1 = old.get(deneb, 1, mixed, kzg);
    ensure(v1.method == V::V1 && !v1.unavailable && v1.rows.size() == 3 && v1.rows[0] && !v1.rows[1] &&
               v1.rows[2] && v1.rows[0]->blob == raw && v1.rows[2]->blob == raw &&
               v1.rows[0]->blob_proof &&
               hex(*v1.rows[0]->blob_proof) == fixture.at("proof").get<std::string>(),
           "wrong Cancun response");
    BlobPool engine(local(argv[5], argv[6]));
    auto v2 = engine.get(fulu, 1, single, kzg);
    ensure(v2.method == V::V2 && !v2.unavailable && v2.rows[0] && v2.rows[0]->blob == raw &&
               v2.rows[0]->cells.size() == 128,
           "wrong Osaka response");
    for (usize i = 0; i < 128; ++i) {
        const auto &entry = v2.rows[0]->cells[i];
        ensure(entry && hex(entry->proof) == fixture.at("proofs").at(i).get<std::string>() &&
                   hex(sha256(entry->cell.items())).substr(2) ==
                       fixture.at("cellDigests").at(i).get<std::string>(),
               "Osaka cells or proof order");
    }
    auto miss = engine.get(fulu, 1, mixed, kzg);
    ensure(miss.unavailable && miss.rows.size() == 3 && !miss.rows[0] && !miss.rows[1] && !miss.rows[2],
           "V2 should be all-or-nothing");
    auto v3 = engine.get(izar, 1, mixed, kzg);
    ensure(v3.method == V::V3 && !v3.unavailable && v3.rows[0] && !v3.rows[1] && v3.rows[2] &&
               v3.rows[0]->blob == raw && v3.rows[2]->blob == raw,
           "wrong V3 sparse result");
    auto block = block_for(izar, {key, Pubkey{0xc0}, key});
    auto root = hash_tree_root(izar, block);
    auto sparse = engine.columns(izar, block, root, kzg, ids);
    ensure(sparse.method == V::V4 && !sparse.unavailable && sparse.complete.empty() &&
               sparse.partial.size() == 3 && sparse.missing.empty() && sparse.group.slot == 1 &&
               sparse.group.beacon_block_root == root,
           "wrong V4 groups");
    for (auto i : ids) {
        const auto &c = sparse.partial.at(i);
        ensure(c.cells_present_bitmap.size() == 3 && c.cells_present_bitmap.count() == 2 &&
                   c.cells_present_bitmap.get(0) && c.cells_present_bitmap.get(2) &&
                   c.kzg_proofs[0] == v2.rows[0]->cells[i]->proof &&
                   c.partial_column[1] == v2.rows[0]->cells[i]->cell &&
                   decode<PartialDataColumnSidecar>(izar, encode(izar, c)) == c,
               "bad partial column bitmap, data or proof");
    }
    std::array<u64, 64> even;
    for (usize i = 0; i < even.size(); ++i)
        even[i] = 2 * i;
    block = block_for(izar, {key});
    root = hash_tree_root(izar, block);
    auto half = engine.columns(izar, block, root, kzg, even);
    ensure(half.complete.size() == 64 && half.partial.empty() && half.missing.empty(),
           "missing V4 column");
    auto recovered = recover_columns(izar, block, root, half.complete, kzg);
    ensure(recovered.blobs.size() == 1 && recovered.blobs[0] == raw && recovered.columns.size() == 128,
           "failed recovery from V4 cells");
    for (usize i = 0; i < 128; ++i)
        ensure(recovered.columns[i].column[0] == v2.rows[0]->cells[i]->cell &&
                   recovered.columns[i].kzg_proofs[0] == v2.rows[0]->cells[i]->proof,
               "recovered columns differ from V2");
    std::cout
        << "eth-cpp V1/V2/V3/V4 verified, recovered the blob and 128 columns from 64 even indices\n";

    auto opts = local(argv[7], argv[6]);
    BlobPool mock(opts);
    reject("fork", [&] { mock.get(izar, 1, single, kzg, {}, V::V1); });
    reject("fork", [&] { mock.get(fulu, 1, single, kzg, {}, V::V4); });
    reject("before Fulu", [&] { mock.get(deneb, 1, single, kzg, ids); });
    reject("duplicate", [&] { mock.get(izar, 1, single, kzg, std::array<u64, 2>{2, 2}); });
    reject("index", [&] { mock.get(izar, 1, single, kzg, std::array<u64, 1>{128}); });
    reject("root", [&] { mock.columns(izar, block, Root{}, kzg, ids); });
    reject("too many", [&] { mock.get(izar, 1, std::vector<Pubkey>(129, key), kzg); });
    ensure(mock.get(izar, 1, {}, kzg).rows.empty(), "empty pool lookup");
    // The mock starts with one complete column, a partial column, and one
    // fully missing column. Every non-null entry is still a real EL proof.
    auto pair = block_for(izar, {key, key});
    auto parts = mock.columns(izar, pair, hash_tree_root(izar, pair), kzg, ids);
    ensure(parts.complete.size() == 1 && parts.complete[0].index == 0 && parts.partial.size() == 1 &&
               parts.partial.at(3).cells_present_bitmap.get(1) && parts.missing == std::vector<u64>{127},
           "wrong V4 cell omissions");
    ensure(mock.get(izar, 1, single, kzg, ids).unavailable, "missing V4 null");
    auto all_missing = mock.get(izar, 1, single, kzg);
    ensure(!all_missing.unavailable && !all_missing.rows[0], "V3 missing versus unavailable");
    ensure(mock.get(izar, 1, single, kzg).unavailable, "missing V3 null");
    for (auto why : {"row count", "proof count", "cell count", "unpaired", "unpaired", "DATA width",
                     "cell proof", "cell proof", "cell proof", "Engine API response", "-38004"})
        reject(why, [&] { mock.get(izar, 1, single, kzg, ids); });
    reject("V2 missing", [&] { mock.get(fulu, 1, single, kzg); });
    reject("commitment", [&] { mock.get(izar, 1, single, kzg); });
    reject("V1 pool result", [&] { mock.get(deneb, 1, single, kzg); });
    reject("blob proof", [&] { mock.get(deneb, 1, single, kzg); });
    auto wide = izar;
    wide.blob_schedule = {{0, 128}};
    auto split = mock.get(wide, 1, std::vector<Pubkey>(128, key), kzg, {}, V::V4);
    ensure(split.rows.size() == 128 && !split.unavailable && !split.rows.back(), "V4 batch split");
    BlobPool backup(opts);
    auto fallback = backup.columns(izar, block, root, kzg, ids);
    ensure(fallback.method == V::V3 && fallback.complete.size() == 3 &&
               fallback.complete.back().index == 127,
           "V3 capability fallback");
    reject("capability", [&] { backup.get(izar, 1, single, kzg, ids, V::V4); });
    std::cout << "Sparse cell pairs, bounds, capability fallback and bad replies checked\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        exercise(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "get-blobs-test " << e.what() << "\n";
        return 1;
    }
}
