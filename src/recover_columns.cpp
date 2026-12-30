// SPDX-License-Identifier: GPL-3.0-only
// Fulu das-core.md recover_matrix, with fork-specific sidecar authentication.
#include "cl/recover_columns.hpp"
#include "cl/build_columns.hpp"

namespace cl {
namespace {
RecoveredColumns recover(const Spec &s, const BeaconBlock &block, const Root &root,
                         std::span<const DataColumnSidecar> supplied, const Kzg &kzg,
                         const SignedBeaconBlockHeader *fulu) {
    const auto &keys =
        fulu ? block.body.blob_kzg_commitments.items()
             : block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    if (keys.empty()) {
        ensure(supplied.empty(), "unexpected columns for empty block");
        return {};
    }

    std::vector<const DataColumnSidecar *> by_index(s.number_of_columns);
    for (const auto &column : supplied) {
        if (fulu) {
            ensure(column.signed_block_header == *fulu && !column.slot &&
                       column.beacon_block_root == Root{},
                   "wrong signed Fulu column header");
            ensure(column.kzg_commitments == block.body.blob_kzg_commitments,
                   "wrong Fulu column commitments");
            ensure(column_included(s, column), "invalid Fulu commitments branch");
        } else {
            ensure(column.slot == block.slot && column.beacon_block_root == root,
                   "column belongs to another block");
            ensure(column.kzg_commitments.empty() && column.kzg_commitments_inclusion_proof.empty() &&
                       column.signed_block_header == SignedBeaconBlockHeader{},
                   "unexpected legacy column fields");
        }
        ensure(column_dimensions(s, column, keys.size()), "wrong recovery column dimensions");
        auto &known = by_index[column.index];
        ensure(!known || *known == column, "conflicting duplicate column");
        known = &column;
    }
    std::vector<u64> indices;
    for (usize i = 0; i < by_index.size(); ++i)
        if (by_index[i])
            indices.push_back(i);
    ensure(indices.size() >= s.number_of_columns / 2, "insufficient distinct columns");

    // Authenticate even surplus columns. An invalid extra input cannot be
    // ignored just because an earlier subset was sufficient for recovery.
    parallel_for(indices.size(), [&](usize lo, usize hi) {
        if (lo == hi)
            return;
        if (supplied.size() == indices.size()) {
            ensure(kzg.columns(s, supplied.subspan(lo, hi - lo), keys), "invalid supplied column proof");
        } else {
            // Repeated identical sidecars need only one proof check per index.
            for (usize i = lo; i < hi; ++i)
                ensure(kzg.column(s, *by_index[indices[i]], keys), "invalid supplied column proof");
        }
    });
    RecoveredColumns result;
    result.distinct = indices.size();
    result.blobs.resize(keys.size());
    std::vector<Kzg::Extension> rows(keys.size());
    parallel_for(keys.size(), [&](usize lo, usize hi) {
        std::vector<View> cells(indices.size());
        for (usize row = lo; row < hi; ++row) {
            for (usize j = 0; j < indices.size(); ++j)
                cells[j] = by_index[indices[j]]->column[row].items();
            auto recovered = kzg.recover_cells(indices, cells);
            ensure(recovered.row.commitment == keys[row], "recovered blob commitment mismatch");
            result.blobs[row] = std::move(recovered.blob);
            rows[row] = std::move(recovered.row);
        }
    });

    // Transposition also checks every regenerated KZG proof against the
    // ordered commitments in the signed block, including previously absent cells.
    if (fulu) {
        result.columns.resize(s.number_of_columns);
        parallel_for(result.columns.size(), [&](usize lo, usize hi) {
            for (usize j = lo; j < hi; ++j) {
                auto &out = result.columns[j];
                out.index = j;
                out.signed_block_header = *fulu;
                out.kzg_commitments = block.body.blob_kzg_commitments;
                out.kzg_commitments_inclusion_proof = supplied.front().kzg_commitments_inclusion_proof;
                for (const auto &row : rows) {
                    out.column.push_back(row.cells.at(j));
                    out.kzg_proofs.push_back(row.proofs.at(j));
                }
            }
            if (lo < hi)
                ensure(kzg.columns(s, std::span(result.columns).subspan(lo, hi - lo), keys),
                       "invalid recovered Fulu column proof");
        });
    } else
        result.columns = columns_from_cells(s, block, root, rows, kzg);
    for (auto index : indices)
        ensure(result.columns[index] == *by_index[index], "recovery changed an authenticated column");
    return result;
}
} // namespace
RecoveredColumns recover_columns(const Spec &s, const BeaconBlock &block, const Root &root,
                                 std::span<const DataColumnSidecar> supplied, const Kzg &kzg) {
    check_column_block(s, block, root,
                       block.body.signed_execution_payload_bid.message.blob_kzg_commitments.size());
    return recover(s, block, root, supplied, kzg, nullptr);
}
RecoveredColumns recover_fulu_columns(const Spec &s, const SignedBeaconBlock &signed_block,
                                      const Root &root, std::span<const DataColumnSidecar> supplied,
                                      const Kzg &kzg) {
    const auto &block = signed_block.message;
    fulu_column_sidecar_width(s, root, block.slot, block.body.blob_kzg_commitments.size());
    const SignedBeaconBlockHeader header{{block.slot, block.proposer_index, block.parent_root,
                                          block.state_root, hash_tree_root(s, block.body)},
                                         signed_block.signature};
    ensure(hash_tree_root(s, header.message) == root, "wrong Fulu column block root");
    return recover(s, block, root, supplied, kzg, &header);
}
} // namespace cl
