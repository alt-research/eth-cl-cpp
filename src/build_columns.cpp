// SPDX-License-Identifier: GPL-3.0-only
// Gloas builder.md, get_data_column_sidecars and get_data_column_sidecars_from_block.
#include "cl/build_columns.hpp"
#include "cl/build_payload.hpp"
#include "cl/execution.hpp"
#include <atomic>

namespace cl {
void check_column_block(const Spec &s, const BeaconBlock &block, const Root &root, usize n) {
    ensure(s.checks_signatures && s.has(Fork::Gloas) && block.slot && s.slots_per_epoch &&
               s.fork_at(block.slot / s.slots_per_epoch) == s.fork,
           "expected a checked Gloas or later block");
    // The c-kzg backend and Ethereum trusted setup implement these dimensions.
    ensure(s.number_of_columns == 128 && s.cells_per_ext_blob == 128 &&
               s.field_elements_per_blob == 4096 && s.field_elements_per_ext_blob == 8192 &&
               s.field_elements_per_cell == 64,
           "unsupported KZG column dimensions");
    const auto &bid = block.body.signed_execution_payload_bid.message;
    ensure(n == bid.blob_kzg_commitments.size() && n <= s.max_blob_commitments_per_block &&
               n <= s.max_blobs(block.slot / s.slots_per_epoch),
           "wrong column blob count");
    ensure(bid.slot == block.slot && bid.parent_block_root == block.parent_root &&
               bid.block_hash != bid.parent_block_hash,
           "column block differs from bid");
    ensure(hash_tree_root(s, block) == root && decode<BeaconBlock>(s, encode(s, block)) == block,
           "wrong column block root or encoding");
}
namespace {
std::vector<DataColumnSidecar> transpose(const Spec &s, const BeaconBlock &block, const Root &root,
                                         std::span<const Kzg::Extension> rows, const Kzg &kzg) {
    if (rows.empty())
        return {};
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    for (usize i = 0; i < rows.size(); ++i) {
        ensure(rows[i].commitment == keys[i] && rows[i].cells.size() == s.number_of_columns &&
                   rows[i].proofs.size() == s.number_of_columns,
               "wrong column row or commitment");
        for (const auto &cell : rows[i].cells)
            ensure(cell.size() == 32 * s.field_elements_per_cell, "wrong column cell size");
    }
    std::vector<DataColumnSidecar> columns(s.number_of_columns);
    std::atomic<bool> invalid = false;
    // Each worker owns disjoint columns. The shared trusted setup is read-only.
    // Stop scheduling further proofs once any column in the batch fails.
    parallel_for(columns.size(), [&](usize lo, usize hi) {
        for (usize j = lo; j < hi; ++j) {
            if (invalid.load(std::memory_order_relaxed))
                return;
            auto &out = columns[j];
            out.index = j;
            out.slot = block.slot;
            out.beacon_block_root = root;
            for (const auto &row : rows) {
                out.column.push_back(row.cells[j]);
                out.kzg_proofs.push_back(row.proofs[j]);
            }
            if (!kzg.column(s, out, keys)) {
                invalid.store(true, std::memory_order_relaxed);
                return;
            }
        }
    });
    ensure(!invalid.load(), "invalid data column proof");
    return columns;
}
} // namespace

std::vector<DataColumnSidecar> columns_from_cells(const Spec &s, const BeaconBlock &block,
                                                  const Root &root, std::span<const Kzg::Extension> rows,
                                                  const Kzg &kzg) {
    check_column_block(s, block, root, rows.size());
    return transpose(s, block, root, rows, kzg);
}

std::vector<DataColumnSidecar> build_columns(const Spec &s, const BeaconBlock &block, const Root &root,
                                             const BuiltPayload &built, const Kzg &kzg) {
    auto n = built.blobs.size();
    check_column_block(s, block, root, n);
    const auto &signed_bid = block.body.signed_execution_payload_bid;
    const auto &bid = signed_bid.message;
    const auto &req = built.request;
    const auto &p = req.execution_payload;
    ensure(bid.builder_index == SELF_BUILD && !bid.value && !bid.execution_payment &&
               (s.has(Fork::Izar) ? signed_bid.pq_signature == PqSignature{}
                                  : signed_bid.signature == INFINITY_SIGNATURE),
           "expected a self-build column bid");
    ensure(p.parent_hash == bid.parent_block_hash && p.block_hash == bid.block_hash &&
               req.parent_beacon_block_root == block.parent_root && p.slot_number == block.slot &&
               p.prev_randao == bid.prev_randao && p.gas_limit == bid.gas_limit &&
               (bid.fee_recipient == Address{} || p.fee_recipient == bid.fee_recipient) &&
               hash_tree_root(s, req.execution_requests) == bid.execution_requests_root &&
               decode<ExecutionRequests>(s, encode(s, req.execution_requests)) ==
                   req.execution_requests &&
               execution_hash(s, req) == p.block_hash,
           "column payload differs from bid");
    ensure(built.commitments.size() == n && req.versioned_hashes.size() == n &&
               built.cell_proofs.size() == n * s.cells_per_ext_blob && p.blob_gas_used == n * 131072,
           "wrong column payload dimensions");
    for (usize i = 0; i < n; ++i) {
        const auto &key = built.commitments[i];
        ensure(key == bid.blob_kzg_commitments[i] && versioned_hash(key) == req.versioned_hashes[i],
               "column payload commitment mismatch");
    }
    // The Engine has already provided ordered cell proofs. Only compute
    // cells and the commitment here, then verify the proofs by column.
    std::vector<Kzg::Extension> rows(n);
    parallel_for(n, [&](usize lo, usize hi) {
        for (usize i = lo; i < hi; ++i) {
            auto &row = rows[i];
            row = kzg.extend_blob(built.blobs[i], false);
            ensure(row.commitment == built.commitments[i], "column blob commitment mismatch");
            auto first = built.cell_proofs.begin() + i * s.cells_per_ext_blob;
            row.proofs.assign(first, first + s.cells_per_ext_blob);
        }
    });
    return transpose(s, block, root, rows, kzg);
}
} // namespace cl
