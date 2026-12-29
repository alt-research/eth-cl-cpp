// SPDX-License-Identifier: GPL-3.0-only
// Signed gossip fixtures, a disposable loopback Engine and in-memory Req/Resp peers.
#include "cl/availability.hpp"
#include "cl/column_responder.hpp"
#include "cl/publish.hpp"
#include <iostream>
#include <numeric>

using namespace cl;
namespace {
using V = BlobMethod;
using Columns = std::vector<DataColumnSidecar>;
template <class F> void reject(std::string_view reason, F run) {
    try {
        run();
    } catch (const std::exception &e) {
        if (std::string_view(e.what()).find(reason) == std::string_view::npos)
            throw;
        return;
    }
    throw Invalid("unexpected availability success");
}

void test(const fs::path &base, Fork fork, std::span<const Kzg::Extension> rows, View raw,
          BlobPool &pool, const Kzg &kzg) {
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
    auto genesis = state.genesis_validators_root;
    auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments;
    ensure(keys.size() == rows.size(), "wrong signed commitment count");
    Columns columns(128);
    for (usize j = 0; j < columns.size(); ++j) {
        auto &column = columns[j];
        column.index = j;
        column.slot = block.slot;
        column.beacon_block_root = root;
        for (usize i = 0; i < rows.size(); ++i) {
            ensure(rows[i].commitment == keys[i], "unexpected signed commitment");
            column.column.push_back(rows[i].cells[j]);
            column.kzg_proofs.push_back(rows[i].proofs[j]);
        }
    }
    ensure(encode(s, columns.front()) == published, "wrong reference cell order");
    ColumnResponder responder(s, genesis);
    responder.add(block, root, std::span(columns).first(64), kzg);
    auto serve = [&](rpc::Protocol method, View input, const auto &send) {
        responder.respond(method, input, send);
    };
    std::vector<u64> ids(64);
    std::iota(ids.begin(), ids.end(), 0);
    ColumnPeer full{ids, serve};
    ColumnPeer never{ids, [](auto, auto, const auto &) {
                         throw std::runtime_error("unexpected extra peer request");
                     }};
    auto run = [&](V version, std::initializer_list<ColumnPeer> peers) {
        return recover_availability(s, genesis, block, root, pool, peers, kzg, version);
    };
    auto check = [&](const AvailabilityResult &r, V method, usize cells, usize local, usize peer,
                     usize requests, usize rejected = 0, bool unavailable = false) {
        const auto &out = r.recovered;
        ensure(r.method == method && r.engine_unavailable == unavailable && r.local_cells == cells &&
                   r.local_columns == local && r.peer_columns == peer && r.requests == requests &&
                   r.rejected == rejected && bool(r.received_bytes) == bool(requests) &&
                   out.distinct == local + peer,
               "wrong availability accounting");
        ensure(out.columns == columns && out.blobs.size() == rows.size(), "wrong recovered matrix");
        for (usize i = 0; i < rows.size(); ++i)
            ensure(std::ranges::equal(out.blobs[i], raw.subspan(i * 131072, 131072)),
                   "wrong original blob bytes");
        std::cout << names[usize(fork)] << " V" << unsigned(method) << " local_cells " << cells
                  << " local_columns " << local << " peer_columns " << peer << " requests " << requests
                  << " rejected " << rejected << std::endl;
    };

    if (fork == Fork::Gloas) {
        reject("column block root", [&] { recover_availability(s, genesis, block, {}, pool, {}, kzg); });
        auto empty = block;
        empty.body.signed_execution_payload_bid.message.blob_kzg_commitments = {};
        auto none = recover_availability(s, genesis, empty, hash_tree_root(s, empty), pool, {}, kzg);
        ensure(none.recovered.columns.empty() && none.recovered.blobs.empty() &&
                   none.method == V::Auto && !none.requests,
               "unexpected empty block lookup");

        check(run(V::Auto, {never}), V::V3, 128, 128, 0, 0);
        check(run(V::V2, {never}), V::V2, 128, 128, 0, 0);
        check(run(V::V2, {full, never}), V::V2, 0, 0, 64, 1, 0, true);
        check(run(V::V3, {full, never}), V::V3, 0, 0, 64, 1);
        // 61 even-index Engine cells. Both bad responses have a valid
        // prefix. No column from either may be kept for the next request.
        auto requested = [&](auto method, View bytes, std::vector<u64> expected) {
            auto q = rpc::Request::read(s, method, bytes);
            const auto &list = std::get<rpc::Columns>(q.params);
            if (list.size() != 1 || list[0].block_root != root || list[0].columns.items() != expected)
                throw std::runtime_error("unexpected peer column selection");
            return q;
        };
        auto partial = [&](auto method, View input, const auto &send) {
            auto q = requested(method, input, {1, 3, 5});
            rpc::Response reply(s, genesis, q);
            send(reply.write(columns[1]));
            reply.finish();
        };
        auto reset = [&](auto method, View input, const auto &send) {
            partial(method, input, send);
            throw Invalid("interrupted stream");
        };
        auto corrupt = [&](auto method, View input, const auto &send) {
            auto q = requested(method, input, {1, 3, 5});
            rpc::Response reply(s, genesis, q);
            send(reply.write(columns[1]));
            auto bad = columns[3];
            bad.kzg_proofs.edit(0)[0] ^= 1;
            send(reply.write(bad));
        };
        auto remaining = [&](auto method, View input, const auto &send) {
            requested(method, input, {3, 5});
            serve(method, input, send);
        };
        std::vector<u64> offer{0, 2, 1, 1, 3, 5, 7};
        check(
            run(V::V4, {{offer, reset}, {offer, corrupt}, {offer, partial}, {offer, remaining}, never}),
            V::V4, 61, 61, 3, 4, 2);
        reject("not enough authenticated cells", [&] { run(V::V4, {}); });
        reject("unpaired missing", [&] { run(V::V4, {never}); });
        reject("invalid pool cell proof", [&] { run(V::V4, {never}); });
        reject("failed with RPC code", [&] { run(V::V4, {never}); });
        reject("unexpected V2 missing", [&] { run(V::V2, {never}); });
    } else {
        // A positional V3 miss needs one full row, so obtain 64 complete
        // peer columns and cross-check their overlap with the 14 local rows.
        check(run(V::V3, {full, never}), V::V3, 14 * 128, 0, 64, 1);
        // Each row contains only 63 hits. The two sets do not intersect,
        // but one well-chosen column contributes the last cell in every row.
        auto last = [&](auto method, View input, const auto &send) {
            auto q = rpc::Request::read(s, method, input);
            const auto &list = std::get<rpc::Columns>(q.params);
            if (list.size() != 1 || list[0].columns.items() != std::vector<u64>{63})
                throw std::runtime_error("failed to select the common missing index");
            serve(method, input, send);
        };
        check(run(V::V4, {{{0, 64, 63, 127}, last}, never}), V::V4, 15 * 63, 0, 1, 1);
        check(run(V::V4, {never}), V::V4, 15 * 64, 0, 0, 0);
        reject("pool blob commitment mismatch", [&] { run(V::V3, {never}); });
    }
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 7, "availability-test SETUP VECTORS BLOBS MOCK_DATA PORT TEST_JWT");
        set_threads(4);
        Kzg kzg(argv[1]);
        auto raw = read_file(argv[3]);
        ensure(raw.size() == 15 * 131072, "expected public fixture blobs");
        std::vector<Kzg::Extension> rows(15);
        parallel_for(rows.size(), [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                rows[i] = kzg.extend_blob(View(raw).subspan(i * 131072, 131072));
        });
        // Give the disposable mock public cell bytes and proofs only.
        Buffer data;
        for (const auto &row : rows) {
            append(data, row.commitment);
            for (auto &cell : row.cells)
                append(data, cell.items());
            for (auto &proof : row.proofs)
                append(data, proof);
        }
        publish(argv[4], data);
        std::string port = argv[5];
        ensure(!port.empty() && port.size() <= 5 && port.find_first_not_of("0123456789") == port.npos,
               "invalid loopback port");
        Options options;
        options.engine = "http://127.0.0.1:" + port;
        options.secret = argv[6];
        BlobPool pool(options);
        test(argv[2], Fork::Gloas, std::span(rows).first(1), raw, pool, kzg);
        test(argv[2], Fork::Izar, rows, raw, pool, kzg);
    } catch (const std::exception &e) {
        std::cerr << "availability-test: " << e.what() << "\n";
        return 1;
    }
}
