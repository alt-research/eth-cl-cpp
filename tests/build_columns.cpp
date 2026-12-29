// SPDX-License-Identifier: GPL-3.0-only
// Test signed consensus-specs gossip blocks with the original 1-blob and
// 15-blob test inputs. Only the expected first column ships with each case.
#include "cl/build_columns.hpp"
#include "cl/node.hpp"
#include <charconv>
#include <iostream>

using namespace cl;
namespace {
using Rows = std::vector<Kzg::Extension>;
void negatives(const Spec &s, const BeaconBlock &block, const Root &root, const Rows &rows,
               const Kzg &kzg) {
    auto reject = [&](const char *why, auto fn) {
        try {
            fn();
        } catch (const Invalid &e) {
            if (std::string_view(e.what()).find(why) == std::string_view::npos)
                throw;
            return;
        }
        throw Invalid("accepted incorrect column input");
    };
    auto assemble = [&](const auto &data) { columns_from_cells(s, block, root, data, kzg); };
    reject("root", [&] { columns_from_cells(s, block, Root{}, rows, kzg); });
    auto bad = s;
    bad.checks_signatures = false;
    reject("checked", [&] { columns_from_cells(bad, block, root, rows, kzg); });
    reject("checked", [&] { columns_from_cells(s.at(Fork::Fulu), block, root, rows, kzg); });
    bad = s;
    --bad.number_of_columns;
    reject("dimensions", [&] { columns_from_cells(bad, block, root, rows, kzg); });
    bad = s;
    bad.blob_schedule = {{0, 14}};
    reject("count", [&] { columns_from_cells(bad, block, root, rows, kzg); });
    auto other = block;
    ++other.slot;
    reject("bid", [&] { columns_from_cells(s, other, hash_tree_root(s, other), rows, kzg); });
    auto changed = rows;
    std::swap(changed[0], changed[1]);
    reject("commitment", [&] { assemble(changed); });
    std::swap(changed[0], changed[1]);
    changed[1].cells[0].edit(0) ^= 1;
    reject("proof", [&] { assemble(changed); });
    changed[1].cells[0].edit(0) ^= 1;
    std::swap(changed[0].proofs[0], changed[1].proofs[0]);
    reject("proof", [&] { assemble(changed); });
    changed[0].proofs.pop_back();
    reject("row", [&] { assemble(changed); });
    changed[0] = rows[0];
    changed[0].cells.back().pop();
    reject("cell size", [&] { assemble(changed); });
    changed.pop_back();
    reject("count", [&] { assemble(changed); });
    auto no_blobs = block;
    no_blobs.body.signed_execution_payload_bid.message.blob_kzg_commitments = {};
    ensure(columns_from_cells(s, no_blobs, hash_tree_root(s, no_blobs), {}, kzg).empty(),
           "empty bid returned columns");
}

void test(const fs::path &base, bool minimal, Fork fork, const Rows &rows, const Kzg &kzg, bool single) {
    auto preset = minimal ? "minimal" : "mainnet";
    auto dir = base / preset / names[usize(fork)] /
               "networking/gossip_data_column_sidecar/pyspec_tests" /
               (single ? "gossip_data_column_sidecar__valid_slot_within_clock_disparity"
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
    Buffer expected;
    for (const auto &entry : fs::directory_iterator(dir)) {
        auto filename = entry.path().filename().string();
        if (filename.starts_with("block_")) {
            auto candidate = decode<SignedBeaconBlock>(s, read_file(entry.path()));
            if (candidate.message.slot)
                signed_block = std::move(candidate);
        } else if (filename.starts_with("data_column_sidecar_")) {
            expected = read_file(entry.path());
        }
    }
    auto &block = signed_block.message;
    ensure(s.checks_signatures && state.slot == 0 && block.slot == 1 && !expected.empty(),
           "missing signed column fixture");
    step.apply(signed_block);
    auto root = latest_root(s, state, step.state_root());
    auto count = single ? 1u : 15u;
    auto columns = columns_from_cells(s, block, root, std::span(rows).first(count), kzg);
    ensure(columns.size() == 128 && encode(s, columns[0]) == expected,
           "column differs from signed gossip vector");
    for (usize i = 0; i < columns.size(); ++i) {
        const auto &c = columns[i];
        ensure(c.index == i && c.slot == block.slot && c.beacon_block_root == root &&
                   c.column.size() == count && c.kzg_proofs.size() == count &&
                   decode<DataColumnSidecar>(s, encode(s, c)) == c,
               "incorrect sidecar encoding");
        for (usize j = 0; j < count; ++j)
            ensure(c.column[j] == rows[j].cells[i] && c.kzg_proofs[j] == rows[j].proofs[i],
                   "column order differs from blob order");
    }
    if (!single && minimal)
        negatives(s, block, root, rows, kzg);
    std::cout << preset << " " << names[usize(fork)] << " signed slot " << block.slot << " blobs "
              << count << " verified columns " << columns.size() << " matched column 0 SSZ" << std::endl;
}
} // namespace
int main(int argc, char **argv) {
    try {
        ensure(argc == 5, "build-columns-test SETUP VECTORS BLOBS THREADS");
        std::string_view arg(argv[4]);
        unsigned workers = 0;
        auto [ptr, ec] = std::from_chars(arg.begin(), arg.end(), workers);
        ensure(ec == std::errc{} && ptr == arg.end(), "invalid worker count");
        set_threads(workers);
        Kzg kzg(argv[1]);
        auto raw = read_file(argv[3]);
        ensure(raw.size() == 15 * 131072, "expected 15 fixture blobs");
        Rows rows(15);
        parallel_for(rows.size(), [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                rows[i] = kzg.extend_blob(View(raw).subspan(i * 131072, 131072));
        });
        for (bool minimal : {true, false})
            for (auto fork : {Fork::Gloas, Fork::Izar})
                for (bool single : {false, true})
                    test(argv[2], minimal, fork, rows, kzg, single);
    } catch (const std::exception &e) {
        std::cerr << "build-columns-test " << e.what() << "\n";
        return 1;
    }
}
