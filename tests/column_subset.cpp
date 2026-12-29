// SPDX-License-Identifier: GPL-3.0-only
#include "cl/column_subset.hpp"
#include "cl/io.hpp"
#include "cl/transition.hpp"
#include <charconv>
#include <chrono>
#include <iostream>
#include <numeric>

using namespace cl;
namespace {
using Columns = Seq<DataColumnSidecar, Shape::Columns>;

template <class F> void reject(std::string_view reason, F test) {
    try {
        test();
    } catch (const Invalid &e) {
        if (std::string_view(e.what()).find(reason) == std::string_view::npos)
            throw;
        return;
    }
    throw Invalid("accepted incorrect column subset");
}

void vectors(const fs::path &base, Fork fork, std::span<const Kzg::Extension> rows, const Kzg &kzg) {
    auto dir = base / "minimal" / names[usize(fork)] /
               "networking/gossip_data_column_sidecar/pyspec_tests" /
               (rows.size() == 1 ? "gossip_data_column_sidecar__valid_slot_within_clock_disparity"
                                 : "gossip_data_column_sidecar__valid");
    Spec s(true, fork);
    configure(s, dir / "config.yaml");
    for (auto f : FORKS)
        if (s.has(f))
            s.epochs[usize(f)] = 0;
    auto state = decode<BeaconState>(s, read_file(dir / "state.ssz_snappy"));
    SignedBeaconBlock block;
    Buffer expected;
    for (const auto &file : fs::directory_iterator(dir)) {
        auto name = file.path().filename().string();
        if (name.starts_with("block_")) {
            auto b = decode<SignedBeaconBlock>(s, read_file(file.path()));
            if (b.message.slot == 1)
                block = std::move(b);
        } else if (name.starts_with("data_column_sidecar_"))
            expected = read_file(file.path());
    }
    ensure(state.slot == 0 && block.message.slot == 1 && !expected.empty(), "missing signed fixture");
    Shared cache;
    Step step(s, state, cache);
    step.apply(block);
    const auto &keys =
        block.message.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    const auto root = hash_tree_root(s, block.message);
    ensure(keys.size() == rows.size(), "wrong signed commitment count");
    const std::array<u64, 3> ids{0, 3, 127};
    Columns columns;
    for (u64 i : {127, 0, 3}) {
        DataColumnSidecar c;
        c.index = i;
        c.slot = block.message.slot;
        c.beacon_block_root = root;
        for (const auto &row : rows) {
            c.column.push_back(row.cells[i]);
            c.kzg_proofs.push_back(row.proofs[i]);
        }
        columns.push_back(std::move(c));
    }
    ensure(encode(s, columns[1]) == expected, "wrong official sidecar");
    auto verify = [&](const Spec &spec, std::span<const Pubkey> commitments,
                      std::span<const u64> requested, View bytes) {
        verify_column_subset(spec, root, block.message.slot, commitments, requested, bytes, kzg);
    };
    const auto raw = encode(s, columns);
    verify(s, keys, ids, raw);
    auto mutate = [&](std::string_view reason, auto change) {
        auto bad = columns;
        change(bad.edit(2));
        reject(reason, [&] { verify(s, keys, ids, encode(s, bad)); });
    };
    mutate("repeated", [&](auto &c) { c = columns[0]; });
    mutate("unrequested", [](auto &c) { c.index = 1; });
    mutate("dimensions", [](auto &c) { c.index = 128; });
    mutate("another block", [](auto &c) { ++c.slot; });
    mutate("another block", [](auto &c) { c.beacon_block_root[31] ^= 1; });
    mutate("proof", [](auto &c) { c.kzg_proofs.edit(c.kzg_proofs.size() - 1)[47] ^= 1; });
    mutate("proof", [](auto &c) { c.column.edit(c.column.size() - 1).edit(2047) ^= 1; });
    reject("commitment count", [&] { verify(s, {}, ids, raw); });
    reject("request count", [&] { verify(s, keys, {}, raw); });
    reject("request count", [&] { verify(s, keys, std::vector<u64>(129), raw); });
    reject("request index", [&] { verify(s, keys, std::array<u64, 3>{0, 3, 3}, raw); });
    reject("request index", [&] { verify(s, keys, std::array<u64, 3>{0, 3, 128}, raw); });
    reject("response size", [&] { verify(s, keys, ids, {}); });
    reject("response size", [&] { verify(s, keys, std::span(ids).first(2), raw); });
    reject("response size", [&] { verify(s, keys, ids, View(raw).first(raw.size() - 1)); });
    auto bad = raw;
    bad.push_back(0);
    reject("response size", [&] { verify(s, keys, ids, bad); });
    bad = raw;
    offset_to(bad, 4, raw.size() + 1);
    reject("SSZ", [&] { verify(s, keys, ids, bad); });
    bad = raw;
    offset_to(bad, 4 * ids.size() + 8, 55);
    reject("SSZ", [&] { verify(s, keys, ids, bad); });
    reject("Gloas", [&] { verify(s.at(Fork::Fulu), keys, ids, raw); });
    auto small = s;
    small.max_payload_size = 56;
    reject("response size", [&] { verify(small, keys, ids, raw); });
    small = s;
    small.max_blob_commitments_per_block = keys.size() - 1;
    reject("commitment count", [&] { verify(small, keys, ids, raw); });
    if (keys.size() > 1) {
        auto wrong = keys;
        std::swap(wrong.front(), wrong.back());
        reject("proof", [&] { verify(s, wrong, ids, raw); });
    }
    std::cout << names[usize(fork)] << " signed slot 1 blobs " << keys.size()
              << " reordered subset and rejection checks passed\n";
}

void benchmark(const Spec &s, const Kzg &kzg, std::span<const Pubkey> keys,
               std::span<const DataColumnSidecar> columns) {
    // Same method, data and worker split. Only the number of columns passed
    // to c-kzg in each call changes. Both paths are warmed before timing.
    for (int pair = -1; pair < 7; ++pair) {
        for (bool grouped : {pair % 2 != 0, pair % 2 == 0}) {
            auto start = std::chrono::steady_clock::now();
            parallel_for(columns.size(), [&](usize lo, usize hi) {
                if (grouped)
                    ensure(kzg.columns(s, columns.subspan(lo, hi - lo), keys), "batch failed");
                else
                    for (usize i = lo; i < hi; ++i)
                        ensure(kzg.column(s, columns[i], keys), "column failed");
            });
            auto dt = std::chrono::steady_clock::now() - start;
            if (pair >= 0)
                std::cout << R"({"pair":)" << pair << R"(,"columns_per_call":)" << (grouped ? 16 : 1)
                          << R"(,"threads":4,"cells":512,"us":)"
                          << std::chrono::duration_cast<std::chrono::microseconds>(dt).count() << "}\n";
        }
    }
}

void orb(const fs::path &config, const fs::path &dir, const Kzg &kzg, bool bench) {
    auto s = read_network(text(config)).at(Fork::Izar);
    auto state = decode<BeaconState>(s, read_file(dir / "parent.ssz"));
    auto block = decode<SignedBeaconBlock>(s, read_file(dir / "block.ssz"));
    auto root = hash_tree_root(s, block.message);
    ensure(block.message.slot == 7814 &&
               hex(root) == "0x0a42f9314844f4a05140651bcb4b0ee1cf110bd9a1c1988108f8959153bb74d1" &&
               hex(hash_tree_root(s, state)) ==
                   "0xb5cfe4004ba15e82d70dfc06a8d1cce6fadc122947d69df63ee9dab680c1fe8d",
           "wrong Orb fixture roots");
    Shared cache;
    Step step(s, state, cache);
    step.apply(block);
    auto &keys = block.message.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    ensure(keys.size() == 8, "unexpected Orb commitment count");
    for (auto [file, start, count] :
         {std::tuple{"first.ssz", 64, 32}, {"second.ssz", 96, 32}, {"columns.ssz", 0, 128}}) {
        std::vector<u64> requested(count);
        std::iota(requested.begin(), requested.end(), start);
        verify_column_subset(s, root, block.message.slot, keys, requested, read_file(dir / file), kzg);
    }
    auto columns = decode<Columns>(s, read_file(dir / "columns.ssz")).items();
    std::ranges::sort(columns, {}, &DataColumnSidecar::index);
    auto first = std::span(columns).first(65);
    ensure(kzg.columns(s, first, keys), "short trailing batch failed");
    first.back().kzg_proofs.edit(7)[47] ^= 1;
    ensure(!kzg.columns(s, first, keys), "accepted bad last proof in trailing batch");
    ensure(!kzg.columns(s, {}, keys), "accepted empty batch");
    if (bench)
        benchmark(s, kzg, keys, first.first(64));
    else
        std::cout << "Orb signed slot 7814 blobs 8 verified 32 + 32 and all 128 columns\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 4 || argc == 5,
               "column-subset-test SETUP (ORB_CONFIG ORB_COLUMNS [--bench] | VECTORS BLOBS THREADS)");
        Kzg kzg(argv[1]);
        if (argc == 4 || std::string_view(argv[4]) == "--bench") {
            set_threads(4);
            orb(argv[2], argv[3], kzg, argc == 5);
            return 0;
        }
        std::string_view arg(argv[4]);
        unsigned workers = 0;
        auto [ptr, ec] = std::from_chars(arg.begin(), arg.end(), workers);
        ensure(ec == std::errc{} && ptr == arg.end(), "invalid thread count");
        set_threads(workers);
        auto raw = read_file(argv[3]);
        ensure(raw.size() == 15 * 131072, "missing public test blobs");
        std::vector<Kzg::Extension> rows(15);
        parallel_for(rows.size(), [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                rows[i] = kzg.extend_blob(View(raw).subspan(i * 131072, 131072));
        });
        for (auto fork : {Fork::Gloas, Fork::Izar}) {
            vectors(argv[2], fork, std::span(rows).first(1), kzg);
            vectors(argv[2], fork, rows, kzg);
        }
    } catch (const std::exception &e) {
        std::cerr << "column-subset-test " << e.what() << "\n";
        return 1;
    }
}
