// SPDX-License-Identifier: GPL-3.0-only
// Signed gossip fixtures, authenticated custody and complete Req/Resp frames.
#include "cl/column_responder.hpp"
#include "cl/node.hpp"
#include <iostream>

using namespace cl;
namespace {
using enum rpc::Protocol;
using Columns = std::vector<DataColumnSidecar>;

template <class F> void reject(std::string_view reason, F run) {
    try {
        run();
    } catch (const Invalid &e) {
        if (std::string_view(e.what()).find(reason) == std::string_view::npos)
            throw;
        return;
    }
    throw Invalid("unexpectedly accepted a column request or admission");
}

DataColumnsByRootIdentifier id(Root root, std::initializer_list<u64> indices) {
    return {.block_root = root, .columns = std::vector<u64>(indices)};
}

rpc::Request range(u64 start, u64 count, std::vector<u64> indices) {
    return {ColumnsByRange, rpc::ColumnRange{{start, count}, std::move(indices)}};
}

Columns read(const Spec &s, const Root &genesis, const ColumnResponder &store,
             const rpc::Request &request, const std::function<void()> &first = {}) {
    rpc::Response reader(s, genesis, request);
    Columns out;
    store.respond(request.method, request.write(s), [&](View bytes) {
        auto decoded = reader.read(bytes);
        ensure(bytes.empty() && std::holds_alternative<DataColumnSidecar>(decoded),
               "unexpected column response chunk");
        out.emplace_back(std::move(std::get<DataColumnSidecar>(decoded)));
        if (out.size() == 1 && first)
            first();
    });
    reader.finish();
    return out;
}

void limits(const Spec &s, const Root &genesis, const BeaconBlock &block, const Root &root,
            const Columns &columns, const Kzg &kzg) {
    auto bytes = encode(s, columns[0]).size();
    reject("limits", [&] { ColumnResponder invalid(s, genesis, 0); });
    reject("limits", [&] { ColumnResponder invalid(s, genesis, 1, 0); });
    reject("limits", [&] { ColumnResponder invalid(s, genesis, 1, 1, 0); });
    auto disabled = s;
    disabled.checks_signatures = false;
    reject("network", [&] { ColumnResponder invalid(disabled, genesis); });
    for (bool count : {false, true}) {
        ColumnResponder store(s, genesis, count ? 2 : 3, count ? 3 * bytes : 2 * bytes, 1);
        store.add(block, root, std::span(columns).first(1), kzg);
        reject("capacity", [&] { store.add(block, root, std::span(columns).subspan(1, 2), kzg); });
        ensure(store.size() == 1 && store.bytes() == bytes, "partial capacity failure");
        store.add(block, root, std::span(columns).first(2), kzg);
        store.add(block, root, std::span(columns).first(2), kzg);
        ensure(store.size() == 2 && store.bytes() == 2 * bytes, "duplicate admission charged twice");
    }
    ColumnResponder store(s, genesis);
    auto add = [&](const Columns &values) { store.add(block, root, values, kzg); };
    reject("root", [&] { store.add(block, Root{}, columns, kzg); });
    auto altered = [&](auto change, std::string_view reason) {
        auto bad = columns;
        change(bad.back());
        reject(reason, [&] { add(bad); });
        ensure(store.size() == 0 && !store.bytes(), "partial failed admission");
    };
    altered([](auto &v) { v.slot++; }, "another block");
    altered([](auto &v) { v.beacon_block_root[0] ^= 1; }, "another block");
    altered([](auto &v) { v.index = 128; }, "dimensions");
    altered([](auto &v) { v.column.pop(); }, "dimensions");
    altered([](auto &v) { v.kzg_proofs.pop(); }, "dimensions");
    altered([](auto &v) { v.signed_block_header.message.slot++; }, "legacy");
    altered([](auto &v) { v.kzg_commitments.push_back({}); }, "legacy");
    altered([](auto &v) { v.column.edit(0).edit(0) ^= 1; }, "proof");
    altered([](auto &v) { v.kzg_proofs.edit(0)[0] ^= 1; }, "proof");
    altered([&](auto &v) { v.index = columns.front().index; }, "duplicate");
    auto sibling = block;
    sibling.body.graffiti[0] ^= 1;
    store.add(block, root, {}, kzg);
    reject("conflicting", [&] { store.add(sibling, hash_tree_root(s, sibling), {}, kzg); });
}

// Additional synthetic branch metadata isolates ordering and branch admission.
// The independent signed fixtures below cover actual proposer authentication.
void branch(const Spec &s, const Root &genesis, const BeaconBlock &block, const Root &root,
            const Columns &columns, const Kzg &kzg) {
    auto child = [&](u64 slot, const Root &parent, bool empty = false) {
        auto copy = block;
        auto &bid = copy.body.signed_execution_payload_bid.message;
        bid.slot = copy.slot = slot;
        bid.parent_block_root = copy.parent_root = parent;
        if (empty)
            bid.blob_kzg_commitments = {};
        return copy;
    };
    auto gap = child(3, root, true);
    auto gap_root = hash_tree_root(s, gap);
    auto last = child(5, gap_root);
    auto last_root = hash_tree_root(s, last);
    auto later = columns;
    for (auto &c : later) {
        c.slot = last.slot;
        c.beacon_block_root = last_root;
    }
    ColumnResponder store(s, genesis, 12, 1 << 20, 3);
    store.add(block, root, {}, kzg);
    reject("extend", [&] { store.add(last, last_root, {}, kzg); });
    store.add(gap, gap_root, {}, kzg);
    store.add(last, last_root, later, kzg);
    store.add(block, root, columns, kzg);
    auto over = child(6, last_root);
    reject("block limit", [&] { store.add(over, hash_tree_root(s, over), {}, kzg); });
    auto by_range = read(s, genesis, store, range(1, 5, {127, 0, 127}));
    ensure(by_range == Columns{columns[0], columns[3], later[0], later[3]}, "range order or ancestry");
    ensure(read(s, genesis, store, range(2, 3, {0})).empty(), "unexpected missing slot");
    ensure(read(s, genesis, store, range(1, 4, {7})) == Columns{columns[2]}, "range endpoint");
    rpc::Columns wanted{id(last_root, {2, 0}), id(gap_root, {0}), id(root, {127}), id(last_root, {2})};
    auto by_root = read(s, genesis, store, {ColumnsByRoot, wanted});
    ensure(by_root == Columns{later[1], later[0], columns[3]}, "wrong root ordering");
}

void exercise(const Spec &s, const Root &genesis, const BeaconBlock &block, const Root &root,
              const Columns &columns, const Kzg &kzg) {
    ColumnResponder store(s, genesis);
    Columns first{columns[3], columns[0], columns[3]};
    store.add(block, root, first, kzg);
    first[1].column.edit(0).edit(0) ^= 1;
    first.clear();
    auto request = range(0, 2, {127, 2, 2, 0, 7});
    auto snapshot = read(s, genesis, store, request, [&] {
        ensure(store.size() == 2, "incorrect partial custody");
        store.add(block, root, std::span(columns).subspan(1, 2), kzg);
    });
    ensure(snapshot == Columns{columns[0], columns[3]}, "input ownership or changing snapshot");
    ensure(read(s, genesis, store, request) == columns, "range order differs");
    ensure(store.size() == 4 && store.bytes() == 4 * encode(s, columns[0]).size(),
           "wrong custody counts");
    rpc::Columns wanted{id(Root{3}, {0}), id(root, {7, 3, 0, 7}), id(root, {0, 127})};
    auto by_root = read(s, genesis, store, {ColumnsByRoot, wanted});
    ensure(by_root == Columns{columns[2], columns[0], columns[3]}, "partial root response differs");
    ensure(read(s, genesis, store, {ColumnsByRoot, rpc::Columns{}}).empty(), "unexpected root reply");
    ensure(read(s, genesis, store, range(0, 2, {})).empty(), "unexpected empty-column reply");
    ensure(read(s, genesis, store, range(UINT64_MAX, 1, {0})).empty(), "overflowing range reply");
    reject("unrecognized fork digest", [&] { read(s, Root{1}, store, request); });
    reject("callback", [&] { read(s, genesis, store, request, [] { throw Invalid("callback"); }); });
    usize sent = 0;
    auto send = [&](View) { ++sent; };
    reject("unsupported column", [&] { store.respond(Ping, {}, send); });
    auto truncated = request.write(s);
    truncated.pop_back();
    reject("", [&] { store.respond(ColumnsByRange, truncated, send); });
    auto raw = wire::request(request.write(s), 20, s.max_payload_size);
    offset_to(raw, 16, 19);
    reject("columns offset",
           [&] { store.respond(ColumnsByRange, wire::message(raw, s.max_payload_size), send); });
    ensure(!sent, "emitted column before rejecting request");
    if (columns.front().column.size() == 1) {
        limits(s, genesis, block, root, columns, kzg);
        branch(s, genesis, block, root, columns, kzg);
    }
}

void test(const fs::path &base, bool minimal, Fork fork, std::span<const Kzg::Extension> rows,
          const Kzg &kzg) {
    auto preset = minimal ? "minimal" : "mainnet";
    auto dir = base / preset / names[usize(fork)] /
               "networking/gossip_data_column_sidecar/pyspec_tests" /
               (rows.size() == 1 ? "gossip_data_column_sidecar__valid_slot_within_clock_disparity"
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
    Columns columns{decode<DataColumnSidecar>(s, published)};
    for (u64 i : {2, 7, 127}) {
        DataColumnSidecar sidecar;
        sidecar.index = i;
        sidecar.slot = block.slot;
        sidecar.beacon_block_root = root;
        for (const auto &row : rows) {
            sidecar.column.push_back(row.cells[i]);
            sidecar.kzg_proofs.push_back(row.proofs[i]);
        }
        columns.push_back(std::move(sidecar));
    }
    exercise(s, state.genesis_validators_root, block, root, columns, kzg);
    std::cout << preset << " " << names[usize(fork)] << " blobs " << rows.size()
              << " signed column response checks passed\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 4, "column-responder-test SETUP VECTORS BLOBS");
        set_threads(4);
        Kzg kzg(argv[1]);
        auto raw = read_file(argv[3]);
        ensure(raw.size() == 15 * 131072, "expected 15 fixture blobs");
        std::vector<Kzg::Extension> rows(15);
        parallel_for(rows.size(), [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                rows[i] = kzg.extend_blob(View(raw).subspan(i * 131072, 131072));
        });
        for (bool minimal : {true, false})
            for (auto fork : {Fork::Gloas, Fork::Izar})
                for (usize count : {1, 15})
                    test(argv[2], minimal, fork, std::span(rows).first(count), kzg);
    } catch (const std::exception &e) {
        std::cerr << "column-responder-test: " << e.what() << "\n";
        return 1;
    }
}
