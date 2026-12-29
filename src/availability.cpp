// SPDX-License-Identifier: GPL-3.0-only
// Engine Osaka / Amsterdam blob pool hits plus checked Gloas column streams.
#include "cl/availability.hpp"
#include "cl/build_columns.hpp"

namespace cl {
namespace {
// Each peer supplies complete columns. Prefer an index that helps the most
// incomplete blob rows. For ties retain the caller's peer preference order.
std::vector<u64> plan(const ColumnPeer &peer, std::span<const PoolBlob> rows, std::vector<usize> counts,
                      usize needed, usize columns) {
    ensure(peer.exchange && peer.indices.size() <= columns, "invalid column peer");
    std::vector<bool> selected(columns);
    for (auto index : peer.indices)
        ensure(index < columns, "invalid column peer index");
    std::vector<u64> wanted;
    while (true) {
        usize best = 0;
        u64 next = 0;
        for (auto index : peer.indices) {
            if (selected[index])
                continue;
            usize useful = 0;
            for (usize i = 0; i < rows.size(); ++i)
                useful += counts[i] < needed && !rows[i].cells[index];
            if (useful > best) {
                best = useful;
                next = index;
            }
        }
        if (!best)
            return wanted;
        selected[next] = true;
        wanted.push_back(next);
        for (usize i = 0; i < rows.size(); ++i)
            counts[i] += !rows[i].cells[next];
    }
}

Kzg::Recovered finish_row(PoolBlob &row, const Pubkey &key, const Kzg &kzg) {
    // V2 and V3 have already authenticated all the cells and recomputed the
    // blob commitment. Keep the complete local row without regenerating proofs.
    if (!row.blob.empty()) {
        Kzg::Recovered out;
        out.blob = std::move(row.blob);
        out.row.commitment = key;
        out.row.cells.reserve(row.cells.size());
        out.row.proofs.reserve(row.cells.size());
        for (auto &part : row.cells) {
            ensure(part.has_value(), "incomplete full Engine blob");
            out.row.cells.push_back(std::move(part->cell));
            out.row.proofs.push_back(part->proof);
        }
        return out;
    }
    std::vector<u64> indices;
    std::vector<View> cells;
    for (usize i = 0; i < row.cells.size(); ++i)
        if (row.cells[i]) {
            indices.push_back(i);
            cells.emplace_back(row.cells[i]->cell.items());
        }
    auto out = kzg.recover_cells(indices, cells);
    ensure(out.row.commitment == key, "availability commitment mismatch");
    for (auto index : indices)
        ensure(row.cells[index]->cell == out.row.cells[index] &&
                   row.cells[index]->proof == out.row.proofs[index],
               "recovery changed an authenticated cell");
    return out;
}
} // namespace

AvailabilityResult recover_availability(const Spec &s, const Root &genesis, const BeaconBlock &block,
                                        const Root &root, BlobPool &pool,
                                        std::span<const ColumnPeer> peers, const Kzg &kzg,
                                        BlobMethod method) {
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    check_column_block(s, block, root, keys.size());
    AvailabilityResult result;
    if (keys.empty())
        return result;
    ensure(peers.size() <= 128 && s.max_payload_size && s.max_payload_size <= (64u << 20),
           "invalid availability bounds");
    // Only the checked lookup can supply local cells. Do not treat a malformed
    // response, an RPC error or a failed proof as a cache miss.
    auto lookup = pool.get(s, block.slot, keys, kzg, {}, method);
    result.method = lookup.method;
    result.engine_unavailable = lookup.unavailable;
    ensure(lookup.rows.size() == keys.size() && lookup.indices.size() == s.number_of_columns,
           "wrong Engine availability dimensions");
    for (usize j = 0; j < lookup.indices.size(); ++j)
        ensure(lookup.indices[j] == j, "wrong Engine cell order");
    std::vector<PoolBlob> rows(keys.size());
    std::vector<usize> counts(keys.size()), present(s.number_of_columns);
    for (usize i = 0; i < keys.size(); ++i) {
        if (!lookup.rows[i]) {
            rows[i].cells.resize(s.number_of_columns);
            continue;
        }
        rows[i] = std::move(*lookup.rows[i]);
        ensure(rows[i].cells.size() == s.number_of_columns, "wrong Engine availability row");
        for (usize j = 0; j < rows[i].cells.size(); ++j)
            if (rows[i].cells[j]) {
                ++counts[i];
                ++present[j];
                ++result.local_cells;
            }
    }
    result.local_columns = std::ranges::count(present, rows.size());
    if (!result.local_cells) {
        ensure(!peers.empty(), "not enough authenticated cells");
        auto sync = sync_columns(s, genesis, block, root, peers, kzg);
        result.peer_columns = sync.recovered.distinct;
        result.requests = sync.requests;
        result.rejected = sync.rejected;
        result.received_bytes = sync.received_bytes;
        result.recovered = std::move(sync.recovered);
        return result;
    }

    const auto needed = s.number_of_columns / 2;
    for (const auto &peer : peers) {
        if (std::ranges::min(counts) >= needed)
            break;
        auto wanted = plan(peer, rows, counts, needed, s.number_of_columns);
        if (wanted.empty())
            continue;
        ColumnPeer request{std::move(wanted), peer.exchange};
        std::vector<DataColumnSidecar> batch;
        ++result.requests;
        try {
            batch = fetch_columns(s, genesis, block, root, request, kzg, result.received_bytes);
        } catch (const Invalid &) {
            ++result.rejected;
            continue;
        }
        // A failed stream contributes no prefix. Overlapping cells must agree
        // with previously verified data at the same commitment and index.
        for (auto &column : batch) {
            for (usize i = 0; i < rows.size(); ++i) {
                auto &hit = rows[i].cells[column.index];
                if (hit) {
                    ensure(hit->cell == column.column[i] && hit->proof == column.kzg_proofs[i],
                           "conflicting authenticated cell");
                    continue;
                }
                hit = PoolCell{std::move(column.column.edit(i)), column.kzg_proofs[i]};
                ++counts[i];
            }
            ++result.peer_columns;
        }
    }
    ensure(std::ranges::min(counts) >= needed, "not enough authenticated cells");
    std::vector<Kzg::Extension> matrix(rows.size());
    auto &out = result.recovered;
    out.distinct = result.local_columns + result.peer_columns;
    out.blobs.resize(rows.size());
    parallel_for(rows.size(), [&](usize lo, usize hi) {
        for (usize i = lo; i < hi; ++i) {
            auto row = finish_row(rows[i], keys[i], kzg);
            out.blobs[i] = std::move(row.blob);
            matrix[i] = std::move(row.row);
        }
    });
    out.columns = columns_from_cells(s, block, root, matrix, kzg);
    return result;
}
} // namespace cl
