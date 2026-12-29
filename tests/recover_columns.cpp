// SPDX-License-Identifier: GPL-3.0-only
// Authenticate the signed consensus-specs gossip block. Omit its published
// column zero and require exact SSZ reconstruction from the other columns.
#include "cl/node.hpp"
#include "cl/recover_columns.hpp"
#include <charconv>
#include <iostream>
#include <numeric>

using namespace cl;
void exercise_column_sync(const Spec &, const Root &, const BeaconBlock &, const Root &,
                          std::span<const DataColumnSidecar>, const Kzg &);
namespace {
using Columns = std::vector<DataColumnSidecar>;
using Rows = std::vector<Kzg::Extension>;

template <class F> void reject(std::string_view reason, F run) {
    try {
        run();
    } catch (const Invalid &e) {
        if (std::string_view(e.what()).find(reason) == std::string_view::npos)
            throw;
        return;
    }
    throw Invalid("accepted incorrect column recovery input");
}

void adapter_checks(const Kzg &kzg, const Kzg::Extension &row) {
    std::vector<u64> indices(64);
    std::iota(indices.begin(), indices.end(), 0);
    std::vector<View> cells;
    for (auto i : indices)
        cells.emplace_back(row.cells[i].items());
    auto run = [&] { kzg.recover_cells(indices, cells); };
    std::swap(indices[0], indices[1]);
    reject("index order", run);
    indices[0] = 0;
    reject("index order", run);
    indices[1] = 1;
    indices.back() = 128;
    reject("index order", run);
    indices.back() = 63;
    cells.back() = cells.back().first(2047);
    reject("cell length", run);
    cells.pop_back();
    reject("cell count", run);
    indices.pop_back();
    reject("cell count", run);
}

void negatives(const Spec &s, const BeaconBlock &block, const Root &root, const Columns &columns,
               const Kzg &kzg) {
    Columns sample(columns.begin(), columns.begin() + 63);
    auto run = [&] { recover_columns(s, block, root, sample, kzg); };
    reject("insufficient distinct", run);
    sample.push_back(columns[1]);
    reject("insufficient distinct", run);
    sample.back() = columns[63];
    sample.push_back(columns[0]);
    sample.back().kzg_proofs.edit(0)[0] ^= 1;
    reject("conflicting duplicate", run);
    sample.back() = columns[0];
    sample.back().column.edit(0).edit(0) ^= 1;
    reject("conflicting duplicate", run);

    // Every extra column is checked even when 64 good ones were supplied.
    auto corrupt = [&](std::string_view why, auto change) {
        sample.back() = columns[127];
        change(sample.back());
        reject(why, run);
    };
    corrupt("another block", [](auto &c) { ++c.slot; });
    corrupt("another block", [](auto &c) { c.beacon_block_root[31] ^= 1; });
    corrupt("dimensions", [](auto &c) { c.index = 128; });
    corrupt("dimensions", [](auto &c) { c.column.pop(); });
    corrupt("dimensions", [](auto &c) { c.kzg_proofs.pop(); });
    corrupt("legacy", [](auto &c) { c.kzg_commitments.push_back({}); });
    corrupt("legacy", [](auto &c) { c.signed_block_header.message.slot = 1; });
    corrupt("legacy", [](auto &c) { c.kzg_commitments_inclusion_proof.push_back({}); });
    corrupt("proof", [](auto &c) { c.column.edit(0).pop(); });
    corrupt("proof", [](auto &c) { c.column.edit(0).edit(0) ^= 1; });
    corrupt("proof", [](auto &c) { c.kzg_proofs.edit(0)[0] ^= 1; });
    corrupt("proof", [](auto &c) { c.index = 65; });
    sample.back() = columns[127];
    reject("root", [&] { recover_columns(s, block, Root{}, sample, kzg); });
    auto bad = s;
    bad.checks_signatures = false;
    reject("checked", [&] { recover_columns(bad, block, root, sample, kzg); });
    bad = s;
    bad.number_of_columns = 64;
    reject("dimensions", [&] { recover_columns(bad, block, root, sample, kzg); });
    reject("checked", [&] { recover_columns(s.at(Fork::Fulu), block, root, sample, kzg); });
    auto empty = block;
    empty.body.signed_execution_payload_bid.message.blob_kzg_commitments = {};
    auto empty_root = hash_tree_root(s, empty);
    reject("unexpected columns", [&] { recover_columns(s, empty, empty_root, sample, kzg); });
    auto result = recover_columns(s, empty, empty_root, {}, kzg);
    ensure(result.columns.empty() && result.blobs.empty() && !result.distinct,
           "unexpected data for empty block");
}

void test(const fs::path &base, bool minimal, Fork fork, const Rows &rows, View blobs, const Kzg &kzg,
          usize n, std::optional<DataColumnSidecar> &other) {
    auto preset = minimal ? "minimal" : "mainnet";
    auto dir = base / preset / names[usize(fork)] /
               "networking/gossip_data_column_sidecar/pyspec_tests" /
               (n == 1 ? "gossip_data_column_sidecar__valid_slot_within_clock_disparity"
                       : "gossip_data_column_sidecar__valid");
    Spec s(minimal, fork);
    configure(s, dir / "config.yaml");
    for (auto f : FORKS)
        if (s.has(f))
            s.epochs[usize(f)] = 0;
    auto state = decode<BeaconState>(s, read_file(dir / "state.ssz_snappy"));
    Shared cache;
    Step step(s, state, cache);
    SignedBeaconBlock signed_block;
    Buffer published;
    for (const auto &file : fs::directory_iterator(dir)) {
        auto name = file.path().filename().string();
        if (name.starts_with("block_")) {
            auto candidate = decode<SignedBeaconBlock>(s, read_file(file.path()));
            if (candidate.message.slot == 1)
                signed_block = std::move(candidate);
        } else if (name.starts_with("data_column_sidecar_"))
            published = read_file(file.path());
    }
    const auto &block = signed_block.message;
    ensure(s.checks_signatures && state.slot == 0 && block.slot == 1 && !published.empty(),
           "missing signed gossip fixture");
    step.apply(signed_block);
    auto root = latest_root(s, state, step.state_root());
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments;
    ensure(keys.size() == n, "wrong fixture commitment count");
    // Independently arrange the known source cells, including their proofs.
    Columns columns(128);
    for (usize j = 0; j < columns.size(); ++j) {
        auto &column = columns[j];
        column.index = j;
        column.slot = block.slot;
        column.beacon_block_root = root;
        for (usize i = 0; i < n; ++i) {
            ensure(rows[i].commitment == keys[i], "wrong fixture commitment");
            column.column.push_back(rows[i].cells[j]);
            column.kzg_proofs.push_back(rows[i].proofs[j]);
        }
    }
    exercise_column_sync(s, state.genesis_validators_root, block, root, columns, kzg);
    Columns subset;
    const usize supplied = minimal ? 64 : n == 1 ? 127 : 65;
    for (usize j = 0; j < supplied; ++j) {
        usize index = !minimal ? (73 * (j + 1)) % 128 : fork == Fork::Izar ? 127 - 2 * j : 127 - j;
        ensure(index, "published column leaked into the recovery sample");
        subset.push_back(columns[index]);
    }
    subset.push_back(subset.front());
    auto recovered = recover_columns(s, block, root, subset, kzg);
    ensure(recovered.distinct == supplied && recovered.blobs.size() == n &&
               recovered.columns == columns && encode(s, recovered.columns[0]) == published,
           "recovered sidecars differ from signed block fixture");
    for (usize i = 0; i < n; ++i)
        ensure(std::ranges::equal(recovered.blobs[i], blobs.subspan(i * 131072, 131072)),
               "recovered blob differs from original bytes");

    if (n == 1) {
        if (other) {
            // These authentic slot-1 columns contain the same cells and
            // proofs but belong to different signed block roots.
            ensure(other->beacon_block_root != root && other->slot == block.slot &&
                       kzg.column(s, *other, keys.items()),
                   "missing alternate valid column");
            subset.push_back(*other);
            reject("another block", [&] { recover_columns(s, block, root, subset, kzg); });
            subset.pop_back();
        }
        other = decode<DataColumnSidecar>(s, published);
    }
    if (minimal && n == 1) {
        negatives(s, block, root, columns, kzg);
        columns[0] = decode<DataColumnSidecar>(s, published);
        auto complete = recover_columns(s, block, root, columns, kzg);
        ensure(complete.columns == recovered.columns && complete.blobs == recovered.blobs &&
                   complete.distinct == 128,
               "complete matrix recovery differs");
    }
    if (minimal && n > 1) {
        std::swap(subset[1].column.edit(0), subset[1].column.edit(1));
        std::swap(subset[1].kzg_proofs.edit(0), subset[1].kzg_proofs.edit(1));
        reject("proof", [&] { recover_columns(s, block, root, subset, kzg); });
    }
    std::cout << preset << " " << names[usize(fork)] << " blobs " << n << " distinct " << supplied
              << " exact columns 128 matched published SSZ" << std::endl;
}
} // namespace
int main(int argc, char **argv) {
    try {
        ensure(argc == 5, "recover-columns-test SETUP VECTORS BLOBS THREADS");
        std::string_view arg(argv[4]);
        unsigned workers = 0;
        auto [end, ec] = std::from_chars(arg.begin(), arg.end(), workers);
        ensure(ec == std::errc{} && end == arg.end() && workers && workers <= 32, "wrong workers");
        set_threads(workers);
        Kzg kzg(argv[1]);
        auto raw = read_file(argv[3]);
        ensure(raw.size() == 15 * 131072, "expected 15 fixture blobs");
        Rows rows(15);
        parallel_for(rows.size(), [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                rows[i] = kzg.extend_blob(View(raw).subspan(i * 131072, 131072));
        });
        adapter_checks(kzg, rows[0]);
        std::optional<DataColumnSidecar> other;
        for (bool minimal : {true, false})
            for (auto fork : {Fork::Gloas, Fork::Izar})
                for (usize n : {1, 15})
                    test(argv[2], minimal, fork, rows, raw, kzg, n, other);
    } catch (const std::exception &e) {
        std::cerr << "recover-columns-test: " << e.what() << "\n";
        return 1;
    }
}
