// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/beacon_http.hpp"
#include "cl/column_subset.hpp"
#include "cl/node.hpp"
#include <future>
#include <iostream>
#include <semaphore>
#include <thread>

namespace cl {
inline void extend_checked_rows(std::span<Kzg::Extension> rows, View blobs,
                                std::span<const Pubkey> keys, const Kzg &kzg) {
    constexpr usize bytes = 4096 * 32;
    ensure(rows.size() == keys.size() && blobs.size() == keys.size() * bytes,
           "wrong recovery blob response size");
    parallel_for(keys.size(), [&](usize lo, usize hi) {
        for (usize i = lo; i < hi; ++i) {
            rows[i] = kzg.extend_blob(blobs.subspan(i * bytes, bytes));
            ensure(rows[i].commitment == keys[i], "recovered blob commitment mismatch");
        }
    });
}

// Single producer, one outstanding GET. Keep the worker's thread-local
// curl connection warm and the KZG work on the caller's existing pool.
class BlobBatchReader {
    std::binary_semaphore ready{0};
    std::packaged_task<Buffer()> pending;
    std::thread worker{[this] {
        for (;;) {
            ready.acquire();
            auto read = std::move(pending);
            if (!read.valid())
                return;
            read();
        }
    }};

  public:
    ~BlobBatchReader() {
        // The last request has finished, leaving an empty task as the stop signal.
        ready.release();
        worker.join();
    }
    template <class Fetch, class Verify> Buffer overlap(Fetch fetch, Verify verify) {
        std::packaged_task<Buffer()> read(std::move(fetch));
        auto result = read.get_future();
        pending = std::move(read);
        ready.release();
        try {
            verify();
        } catch (...) {
            // Drain the speculative response before releasing its borrowed
            // inputs. An earlier verification failure takes precedence.
            result.wait();
            throw;
        }
        return result.get();
    }
};

// Gloas bids bind the ordered commitments directly. Some Beacon APIs can
// serve blobs by versioned hash but cannot serve any historical sidecars.
inline CheckColumns derive_columns(std::string source, std::shared_ptr<Kzg> kzg,
                                   const ColumnSelection &indices) {
    check_column_indices(indices);
    return [source = std::move(source), kzg = std::move(kzg), indices](
               const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> keys,
               const SignedBeaconBlockHeader *fulu, const ColumnSink &save) {
        ensure(!fulu, "cannot derive Fulu inclusion proofs from blobs");
        auto width = column_sidecar_width(s, root, slot, keys);
        ensure(width + 4 <= (64u << 20) / indices.size(), "oversized derived column list");
        // A filtered endpoint can return a blob just once even when the
        // signed bid includes it repeatedly. Group identical commitments
        // across batch boundaries and restore every original row below.
        std::vector<Pubkey> unique;
        std::vector<usize> positions;
        for (const auto &key : keys) {
            auto it = std::find(unique.begin(), unique.end(), key);
            positions.push_back(it - unique.begin());
            if (it == unique.end())
                unique.push_back(key);
        }
        std::vector<DataColumnSidecar> columns(indices.size());
        for (usize i = 0; i < indices.size(); ++i) {
            columns[i].index = indices[i];
            columns[i].slot = slot;
            columns[i].beacon_block_root = root;
            columns[i].column = std::vector<Cell>(keys.size());
            columns[i].kzg_proofs = std::vector<Pubkey>(keys.size());
        }
        // Bound each response to six blobs for servers enforcing the Deneb
        // list limit. Only fetch ahead within this authenticated bid.
        auto batch_at = [&](usize start) {
            return std::span<const Pubkey>(unique).subspan(start, std::min<usize>(6, unique.size() - start));
        };
        auto fetch = [&](usize start) {
            auto batch = batch_at(start);
            std::vector<Root> hashes;
            for (const auto &key : batch)
                hashes.push_back(versioned_hash(key));
            auto bytes = batch.size() * 131072;
            auto blobs = beacon_blobs(source, root, bytes, hashes);
            ensure(blobs.size() == bytes, "wrong recovery blob response size");
            return blobs;
        };
        auto blobs = fetch(0);
        for (usize start = 0; start < unique.size();) {
            auto batch = batch_at(start);
            std::vector<Kzg::Extension> rows(batch.size());
            auto extend = [&] { extend_checked_rows(rows, blobs, batch, *kzg); };
            auto next = start + batch.size();
            if (next < unique.size()) {
                thread_local BlobBatchReader reader;
                blobs = reader.overlap([&] { return fetch(next); }, extend);
            } else {
                extend();
            }
            for (usize i = 0; i < positions.size(); ++i) {
                if (positions[i] < start || positions[i] >= start + batch.size())
                    continue;
                const auto &row = rows[positions[i] - start];
                for (auto &c : columns) {
                    c.column.edit(i) = row.cells.at(c.index);
                    c.kzg_proofs.edit(i) = row.proofs.at(c.index);
                }
            }
            start = next;
        }
        verify_column_subset(s, root, slot, keys, indices, columns, *kzg, nullptr);
        if (save)
            save(columns);
        std::cout << "source_blobs " << slot << " " << hex(root) << " count " << unique.size()
                  << " commitments " << keys.size() << "\n"
                  << "verified_columns " << slot << " " << hex(root) << " count " << indices.size()
                  << " blobs " << keys.size() << "\n";
    };
}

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
        extend_checked_rows(rows, blobs, keys, kzg);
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
