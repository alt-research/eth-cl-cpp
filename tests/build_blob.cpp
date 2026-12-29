// SPDX-License-Identifier: GPL-3.0-only
// Unsigned test-only build against the disposable chain in build_blob.py.
#include "cl/build_payload.hpp"
#include "cl/build_columns.hpp"
#include <iostream>

using namespace cl;
namespace {
// This private execution chain has no CL signer. Use a canonical unsigned
// block fixture carrying the bid for the real Engine-validated payload.
void check_columns(const Spec &s, const BuiltPayload &built, const Kzg &kzg) {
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
    bid.slot = p.slot_number;
    bid.blob_kzg_commitments = built.commitments;
    bid.execution_requests_root = hash_tree_root(s, built.request.execution_requests);
    auto root = hash_tree_root(s, block);
    auto columns = build_columns(s, block, root, built, kzg);
    ensure(columns.size() == 128, "expected 128 data columns");
    Buffer original;
    for (usize i = 0; i < columns.size(); ++i) {
        auto &c = columns[i];
        ensure(c.slot == p.slot_number && c.beacon_block_root == root && c.index == i &&
                   c.column.size() == 1 && c.kzg_proofs.size() == 1 &&
                   c.kzg_proofs[0] == built.cell_proofs[i] &&
                   decode<DataColumnSidecar>(s, encode(s, c)) == c,
               "incorrect Engine data column");
        if (i < 64)
            append(original, c.column[0].items());
    }
    ensure(original == built.blobs[0], "original blob differs from systematic cells");
    auto corrupt = [&](const char *why, auto change) {
        auto bad = built;
        change(bad);
        try {
            build_columns(s, block, root, bad, kzg);
        } catch (const Invalid &e) {
            if (std::string_view(e.what()).find(why) == std::string_view::npos)
                throw;
            return;
        }
        throw Invalid("accepted modified column input");
    };
    corrupt("differs", [](auto &b) { b.request.execution_payload.prev_randao[0] ^= 1; });
    corrupt("differs", [](auto &b) { b.request.execution_payload.state_root[0] ^= 1; });
    corrupt("differs", [](auto &b) { b.request.execution_requests.deposits.push_back({}); });
    corrupt("dimensions", [](auto &b) { b.cell_proofs.pop_back(); });
    corrupt("commitment", [](auto &b) { b.commitments[0][0] ^= 1; });
    corrupt("commitment", [](auto &b) { b.request.versioned_hashes.edit(0)[0] ^= 1; });
    corrupt("blob commitment", [](auto &b) { b.blobs[0].back() ^= 1; });
    corrupt("column proof", [](auto &b) { b.cell_proofs[0][0] ^= 1; });
    std::cout << "verified_columns " << columns.size() << " rejected_column_inputs 8\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        ensure(argc >= 5, "build-blob-test PORT JWT SETUP HEAD [EXPECTED_ERROR ...]");
        std::string port = argv[1];
        ensure(!port.empty() && port.size() <= 5 && port.find_first_not_of("0123456789") == port.npos,
               "invalid loopback port");
        Options opts;
        opts.engine = "http://127.0.0.1:" + port;
        opts.secret = argv[2];
        opts.bogota_time = 0;
        Kzg kzg(argv[3]);
        Spec s;
        s.epochs.fill(0);
        s.fork = Fork::Izar;
        s.deposit_chain_id = 31337;
        PayloadBuild attrs{};
        auto head = unhex(argv[4]);
        ensure(head.size() == 32, "expected execution parent");
        attrs.head = chunk(head);
        attrs.slot = 2;
        attrs.timestamp = 24;
        attrs.parent_number = 1;
        attrs.target_gas_limit = attrs.parent_gas_limit = 30000000;
        attrs.parent_beacon_root = Root{0x11};
        attrs.prev_randao = Root{0x22};
        attrs.fee_recipient = Address{0x33};
        auto built = build_payload(opts, s, attrs, &kzg);
        auto &p = built.request.execution_payload;
        ensure(p.transactions.size() == 1 && p.blob_gas_used == 131072 &&
                   built.request.versioned_hashes.size() == 1 && built.commitments.size() == 1 &&
                   built.blobs.size() == 1 && built.cell_proofs.size() == 128,
               "expected a one-blob candidate");
        check_columns(s, built, kzg);
        auto bytes = built.blobs.front();
        append(bytes, built.commitments.front());
        for (auto &proof : built.cell_proofs)
            append(bytes, proof);
        append(bytes, built.request.versioned_hashes[0]);
        std::cout << "bundle_digest " << hex(sha256(bytes)) << "\nblock_hash " << hex(p.block_hash)
                  << "\n";
        // Reuse the same validated setup for the recorded negative cases.
        for (int i = 5; i < argc; ++i) {
            try {
                build_payload(opts, s, attrs, &kzg);
            } catch (const Invalid &e) {
                if (std::string_view(e.what()).find(argv[i]) == std::string_view::npos)
                    throw;
                continue;
            }
            throw Invalid("accepted a corrupted blob bundle");
        }
    } catch (const std::exception &e) {
        std::cerr << "build-blob-test " << e.what() << "\n";
        return 1;
    }
}
