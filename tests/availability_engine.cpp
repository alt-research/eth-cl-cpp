// SPDX-License-Identifier: GPL-3.0-only
// Loopback execution clients, unsigned test blocks and in-memory column streams.
#include "cl/availability.hpp"
#include "cl/build_columns.hpp"
#include "cl/build_payload.hpp"
#include "cl/column_responder.hpp"
#include <iostream>
#include <numeric>

using namespace cl;
namespace {
using V = BlobMethod;
using Columns = std::vector<DataColumnSidecar>;

Options engine(std::string port, const fs::path &auth) {
    ensure(!port.empty() && port.size() <= 5 && port.find_first_not_of("0123456789") == port.npos,
           "invalid loopback port");
    Options opts;
    opts.engine = "http://127.0.0.1:" + port;
    opts.secret = auth;
    opts.bogota_time = 0;
    return opts;
}

// This execution chain has no CL state or validator. Bind the unsigned
// test block to the payload checked by build_payload and build_columns.
BeaconBlock candidate(const Spec &s, const BuiltPayload &built) {
    const auto &p = built.request.execution_payload;
    auto block = zero<BeaconBlock>(s);
    block.slot = p.slot_number;
    block.parent_root = built.request.parent_beacon_block_root;
    auto &bid = block.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = p.parent_hash;
    bid.parent_block_root = block.parent_root;
    bid.block_hash = p.block_hash;
    bid.prev_randao = p.prev_randao;
    bid.fee_recipient = p.fee_recipient;
    bid.gas_limit = p.gas_limit;
    bid.builder_index = SELF_BUILD;
    bid.slot = block.slot;
    bid.blob_kzg_commitments = built.commitments;
    bid.execution_requests_root = hash_tree_root(s, built.request.execution_requests);
    return block;
}

void exercise(const Spec &s, const BeaconBlock &block, const Root &root, const Columns &columns,
              const std::vector<Buffer> &blobs, BlobPool &warm, BlobPool &cold, const Kzg &kzg) {
    const bool mixed = blobs.size() == 2;
    const Root genesis{0x42};
    // Only parity cells can be fetched. The original systematic half must
    // be recovered from the parity half for every absent row.
    ColumnResponder responder(s, genesis);
    ensure(columns.size() == 128, "wrong reference column count");
    responder.add(block, root, std::span(columns).last(64), kzg);
    std::vector<u64> ids(64);
    std::iota(ids.begin(), ids.end(), 64);
    usize calls = 0, replies = 0;
    ColumnPeer peer{ids, [&](rpc::Protocol method, View bytes, const auto &send) {
                        ++calls;
                        responder.respond(method, bytes, [&](View response) {
                            send(response);
                            ++replies;
                        });
                    }};
    auto test = [&](BlobPool &pool, V version, usize cells, bool unavailable = false) {
        calls = replies = 0;
        auto out =
            recover_availability(s, genesis, block, root, pool, std::span(&peer, 1), kzg, version);
        auto method = version == V::Auto ? V::V3 : version;
        const usize local = cells && !mixed ? 128 : 0;
        const usize remote = local ? 0 : 64;
        ensure(out.method == method && out.engine_unavailable == unavailable &&
                   out.local_cells == cells && out.local_columns == local && replies == remote &&
                   out.peer_columns == remote && !out.rejected && calls == (remote ? 1u : 0u) &&
                   out.requests == calls && bool(out.received_bytes) == bool(remote) &&
                   out.recovered.distinct == local + remote,
               "wrong local or peer availability accounting");
        ensure(out.recovered.blobs == blobs && out.recovered.columns == columns,
               "wrong recovered blob, cell or proof order");
        std::cout << (mixed ? "synthetic-pair" : (&pool == &warm ? "candidate" : "cold")) << " V"
                  << unsigned(method) << " local_cells " << cells << " peer_columns " << remote
                  << " recovered_columns " << out.recovered.columns.size() << std::endl;
    };
    if (!mixed) {
        test(warm, V::V2, 128);
        test(warm, V::Auto, 128);
        test(warm, V::V4, 128);
        test(cold, V::V2, 0, true);
        test(cold, V::Auto, 0);
        test(cold, V::V4, 0);
    } else {
        // A V2 miss discards all rows. V3 and V4 keep the known second row.
        test(warm, V::V2, 0, true);
        test(warm, V::Auto, 128);
        test(warm, V::V4, 128);
    }
    calls = replies = 0;
    peer.indices.pop_back();
    try {
        recover_availability(s, genesis, block, root, mixed ? warm : cold, std::span(&peer, 1), kzg,
                             V::V4);
    } catch (const Invalid &e) {
        if (std::string_view(e.what()) !=
            (mixed ? "not enough authenticated cells" : "not enough authenticated columns"))
            throw;
        ensure(calls == 1 && replies == 63, "expected 63 authenticated parity columns");
        std::cout << (mixed ? "mixed" : "cold") << " rejected_63_columns\n";
        return;
    }
    throw Invalid("recovery accepted only 63 columns for a missing blob");
}

void run(int argc, char **argv) {
    ensure(argc == 7, "availability-engine-test SETUP PARENT PORT AUTH EMPTY_PORT EMPTY_AUTH");
    set_threads(4);
    Kzg kzg(argv[1]);
    auto parent = unhex(argv[2]);
    ensure(parent.size() == 32, "invalid execution parent");
    auto local = engine(argv[3], argv[4]);
    BlobPool warm(local), cold(engine(argv[5], argv[6]));
    Spec s;
    s.epochs.fill(0);
    s.fork = Fork::Izar;
    s.deposit_chain_id = 31337;
    PayloadBuild attrs{};
    attrs.head = chunk(parent);
    attrs.slot = 2;
    attrs.timestamp = 24;
    attrs.parent_number = 1;
    attrs.target_gas_limit = attrs.parent_gas_limit = 30000000;
    attrs.parent_beacon_root = Root{0x11};
    attrs.prev_randao = Root{0x22};
    attrs.fee_recipient = Address{0x33};
    auto built = build_payload(local, s, attrs, &kzg);
    const auto &p = built.request.execution_payload;
    ensure(built.blobs.size() == 1 && p.transactions.size() == 1, "expected one blob transaction");
    auto block = candidate(s, built);
    auto root = hash_tree_root(s, block);
    auto columns = build_columns(s, block, root, built, kzg);
    auto data = built.blobs.front();
    append(data, built.commitments.front());
    for (const auto &proof : built.cell_proofs)
        append(data, proof);
    append(data, built.request.versioned_hashes[0]);
    std::cout << "bundle_digest " << hex(sha256(data)) << "\ntx " << hex(p.transactions[0].items())
              << "\n";
    exercise(s, block, root, columns, built.blobs, warm, cold, kzg);

    // The fixture supplies only one signed transaction. Construct a separate
    // synthetic block with a missing first row, never sent to either Engine.
    auto missing = built.blobs.front();
    std::swap(missing[31], missing[63]);
    const std::array rows{kzg.extend_blob(missing), kzg.extend_blob(built.blobs.front())};
    ensure(rows[0].commitment != rows[1].commitment && rows[1].commitment == built.commitments.front(),
           "invalid mixed fixture");
    auto &bid = block.body.signed_execution_payload_bid.message;
    bid.block_hash = Root{0x55};
    bid.blob_kzg_commitments = std::vector<Pubkey>{rows[0].commitment, rows[1].commitment};
    root = hash_tree_root(s, block);
    columns = columns_from_cells(s, block, root, rows, kzg);
    exercise(s, block, root, columns, {missing, built.blobs.front()}, warm, cold, kzg);
}
} // namespace

int main(int argc, char **argv) {
    try {
        run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "availability-engine-test " << e.what() << "\n";
        return 1;
    }
}
