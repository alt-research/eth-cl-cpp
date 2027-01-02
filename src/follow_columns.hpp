// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/beacon_http.hpp"
#include "cl/column_subset.hpp"
#include "cl/node.hpp"
#include <iostream>

namespace cl {
// A Beacon node can return a well-formed partial list if its local store
// lacks an index. Verify every supplied sidecar before requesting parity or blobs.
// Reconstruct the original selection so archive readers need no new policy.
template <bool FromBlobs = false, class Fetch>
Seq<DataColumnSidecar, Shape::Columns>
complete_columns(const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> keys,
                 const SignedBeaconBlockHeader *fulu, const ColumnSelection &indices, View raw,
                 const Kzg &kzg, const Fetch &fetch) {
    auto width = fulu ? fulu_column_sidecar_width(s, root, slot, keys.size())
                      : column_sidecar_width(s, root, slot, keys);
    auto count = raw.size() / (width + 4);
    if (count >= indices.size() || !count || raw.size() % (width + 4))
        return verify_column_subset(s, root, slot, keys, indices, raw, kzg, fulu);

    std::array<bool, follow_column_limit> wanted{}, present{};
    for (auto index : indices)
        wanted[index] = true;
    std::vector<u64> received, missing;
    for (usize i = 0; i < count; ++i) {
        auto offset = count * 4 + i * width;
        ensure(offset_at(raw, 4 * i) == offset, "invalid column subset SSZ offset");
        auto index = decode<u64>(s, raw.subspan(offset, 8));
        ensure(index < wanted.size() && wanted[index] && !present[index],
               "unrequested or repeated column response");
        present[index] = true;
        received.push_back(index);
    }
    auto columns = verify_column_subset(s, root, slot, keys, received, raw, kzg, fulu);
    for (auto index : indices)
        if (!present[index])
            missing.push_back(index);
    std::vector<Kzg::Extension> rows(keys.size());
    if constexpr (FromBlobs) {
        // The Beacon API returns a fixed-width SSZ list in commitment order.
        // Keep all received columns. Only fill gaps from authenticated rows.
        constexpr usize bytes = 4096 * 32;
        ensure(keys.size() <= (64u << 20) / bytes, "oversized recovery blob request");
        auto blobs = fetch(root, keys.size() * bytes);
        ensure(blobs.size() == keys.size() * bytes, "wrong recovery blob response size");
        parallel_for(keys.size(), [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i) {
                rows[i] = kzg.extend_blob(View(blobs).subspan(i * bytes, bytes));
                ensure(rows[i].commitment == keys[i], "recovered blob commitment mismatch");
            }
        });
    } else {
        std::vector<u64> spare;
        for (usize i = 0; i < wanted.size() && spare.size() < missing.size(); ++i)
            if (!wanted[i])
                spare.push_back(i);
        auto extra = fetch(root, spare, spare.size() * (4 + width));
        auto parity = verify_column_subset(s, root, slot, keys, spare, extra, kzg, fulu);

        std::array<const DataColumnSidecar *, follow_column_limit> by_index{};
        for (const auto &c : columns)
            by_index[c.index] = &c;
        for (const auto &c : parity)
            by_index[c.index] = &c;
        std::vector<u64> supplied;
        for (usize i = 0; i < by_index.size(); ++i)
            if (by_index[i])
                supplied.push_back(i);
        ensure(supplied.size() == indices.size(), "insufficient distinct columns");
        parallel_for(keys.size(), [&](usize lo, usize hi) {
            std::vector<View> cells(supplied.size());
            for (usize row = lo; row < hi; ++row) {
                for (usize j = 0; j < supplied.size(); ++j)
                    cells[j] = by_index[supplied[j]]->column[row].items();
                auto recovered = kzg.recover_cells(supplied, cells);
                ensure(recovered.row.commitment == keys[row], "recovered blob commitment mismatch");
                rows[row] = std::move(recovered.row);
            }
        });
    }
    for (auto index : missing) {
        DataColumnSidecar c;
        c.index = index;
        if (fulu) {
            c.signed_block_header = *fulu;
            c.kzg_commitments = columns[0].kzg_commitments;
            c.kzg_commitments_inclusion_proof = columns[0].kzg_commitments_inclusion_proof;
        } else {
            c.slot = slot;
            c.beacon_block_root = root;
        }
        for (const auto &row : rows) {
            c.column.push_back(row.cells.at(index));
            c.kzg_proofs.push_back(row.proofs.at(index));
        }
        columns.push_back(std::move(c));
    }
    verify_column_subset(s, root, slot, keys, indices, columns.items(), kzg, fulu);
    if constexpr (FromBlobs)
        std::cout << "recovery_blobs " << slot << " " << hex(root) << " count " << keys.size() << "\n";
    std::cout << "recovered_columns " << slot << " " << hex(root) << " count " << missing.size()
              << "\n";
    return columns;
}

// The fetch callback can change at every checkpoint as prefetch queues
// start and drain. Its containing Chain must outlive this verifier.
inline CheckColumns require_columns(const FetchByRoot &fetch, std::shared_ptr<Kzg> kzg,
                                    const ColumnSelection &indices, std::string recovery_source = {},
                                    bool from_blobs = false) {
    check_column_indices(indices);
    return [&fetch, indices, kzg = std::move(kzg), source = std::move(recovery_source), from_blobs](
               const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> commitments,
               const SignedBeaconBlockHeader *fulu, const ColumnSink &save) {
        ensure(bool(fetch), "missing data column source");
        auto data = fetch(slot, root);
        ensure(!data.empty(), "required data columns unavailable");
        auto fetch_parity = [&](const Root &block, std::span<const u64> spare, usize limit) {
            return beacon_columns(source, block, spare, limit, 45000);
        };
        auto columns = [&] {
            if (source.empty())
                return verify_column_subset(s, root, slot, commitments, indices, data, *kzg, fulu);
            if (from_blobs) {
                auto blobs = [&](const Root &id, usize n) { return beacon_blobs(source, id, n); };
                return complete_columns<true>(s, root, slot, commitments, fulu, indices, data, *kzg, blobs);
            }
            return complete_columns(s, root, slot, commitments, fulu, indices, data, *kzg, fetch_parity);
        }();
        if (save)
            save(columns.items());
        std::cout << "verified_columns " << slot << " " << hex(root) << " count " << indices.size()
                  << " blobs " << commitments.size() << "\n";
    };
}
} // namespace cl
