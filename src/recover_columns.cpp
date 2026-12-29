// SPDX-License-Identifier: GPL-3.0-only
// Fulu das-core.md recover_matrix, with Gloas-or-later block-bound columns.
#include "cl/recover_columns.hpp"
#include "cl/build_columns.hpp"

namespace cl {
RecoveredColumns recover_columns(const Spec &s, const BeaconBlock &block, const Root &root,
                                 std::span<const DataColumnSidecar> supplied, const Kzg &kzg) {
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    check_column_block(s, block, root, keys.size());
    if (keys.empty()) {
        ensure(supplied.empty(), "unexpected columns for empty block");
        return {};
    }

    std::vector<const DataColumnSidecar *> by_index(s.number_of_columns);
    for (const auto &column : supplied) {
        ensure(column.slot == block.slot && column.beacon_block_root == root,
               "column belongs to another block");
        ensure(column.kzg_commitments.empty() && column.kzg_commitments_inclusion_proof.empty() &&
                   column.signed_block_header == SignedBeaconBlockHeader{},
               "unexpected legacy column fields");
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
    result.columns = columns_from_cells(s, block, root, rows, kzg);
    for (auto index : indices)
        ensure(result.columns[index] == *by_index[index], "recovery changed an authenticated column");
    return result;
}
} // namespace cl
