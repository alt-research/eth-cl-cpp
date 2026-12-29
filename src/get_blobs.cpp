// SPDX-License-Identifier: GPL-3.0-only
// Execution APIs, Cancun/Osaka/Amsterdam engine_getBlobsV1..V4.
#include "cl/get_blobs.hpp"
#include "cl/build_columns.hpp"
#include <numeric>

namespace cl {
namespace {
using Json = nlohmann::json;
Buffer bytes(const Json &item, usize width) {
    ensure(item.is_string(), "expected blob pool DATA");
    const auto &s = item.get_ref<const std::string &>();
    ensure(s.size() == 2 + 2 * width && s.starts_with("0x"), "wrong blob pool DATA width");
    return unhex(s);
}
Pubkey proof(const Json &item) {
    auto raw = bytes(item, 48);
    Pubkey out;
    std::copy(raw.begin(), raw.end(), out.begin());
    return out;
}
std::vector<u64> selected(std::span<const u64> indices) {
    ensure(indices.size() <= 128, "too many cell indices");
    std::vector<u64> out(indices.begin(), indices.end());
    if (out.empty()) {
        out.resize(128);
        std::iota(out.begin(), out.end(), 0);
    } else {
        std::sort(out.begin(), out.end());
        ensure(out.back() < 128 && std::adjacent_find(out.begin(), out.end()) == out.end(),
               "bad or duplicate cell index");
    }
    return out;
}
PoolBlob decode_row(const Json &row, unsigned version, usize count, const Pubkey &key, const Kzg &kzg) {
    ensure(row.is_object(), "invalid blob pool row");
    PoolBlob result;
    if (version != 4) {
        ensure(row.contains("blob"), "missing pool blob");
        result.blob = bytes(row.at("blob"), 131072);
    }
    if (version == 1) {
        ensure(row.contains("proof"), "missing pool blob proof");
        result.blob_proof = proof(row.at("proof"));
        BlobSidecar b;
        b.blob = result.blob;
        b.kzg_commitment = key;
        b.kzg_proof = *result.blob_proof;
        ensure(kzg.blob(b), "invalid pool blob proof");
        return result;
    }
    ensure(row.contains("proofs") && row.at("proofs").is_array() && row.at("proofs").size() == count,
           "wrong pool proof count");
    const auto &proofs = row.at("proofs");
    result.cells.resize(count);
    if (version == 4) {
        ensure(row.contains("blob_cells") && row.at("blob_cells").is_array() &&
                   row.at("blob_cells").size() == count,
               "wrong pool cell count");
        const auto &cells = row.at("blob_cells");
        for (usize j = 0; j < count; ++j) {
            ensure(cells[j].is_null() == proofs[j].is_null(), "unpaired missing cell or proof");
            if (!cells[j].is_null())
                result.cells[j] = PoolCell{bytes(cells[j], 2048), proof(proofs[j])};
        }
    } else {
        auto extension = kzg.extend_blob(result.blob, false);
        ensure(extension.commitment == key && extension.cells.size() == count,
               "pool blob commitment mismatch");
        for (usize j = 0; j < count; ++j)
            result.cells[j] = PoolCell{std::move(extension.cells[j]), proof(proofs[j])};
    }
    return result;
}
void verify_cells(const Spec &s, u64 slot, const BlobLookup &out, std::span<const Pubkey> keys,
                  const Kzg &kzg) {
    // Check even a single returned cell in an otherwise missing column.
    parallel_for(out.indices.size(), [&](usize lo, usize hi) {
        for (usize j = lo; j < hi; ++j) {
            DataColumnSidecar column;
            column.index = out.indices[j];
            column.signed_block_header.message.slot = slot;
            for (usize i = 0; i < out.rows.size(); ++i) {
                const auto &row = out.rows[i];
                if (!row || !row->cells[j])
                    continue;
                const auto &hit = *row->cells[j];
                column.kzg_commitments.push_back(keys[i]);
                column.column.push_back(hit.cell);
                column.kzg_proofs.push_back(hit.proof);
            }
            ensure(column.column.empty() || kzg.column(s, column, column.kzg_commitments.items()),
                   "invalid pool cell proof");
        }
    });
}
} // namespace

BlobLookup BlobPool::get(const Spec &s, u64 slot, std::span<const Pubkey> keys, const Kzg &kzg,
                         std::span<const u64> indices, BlobMethod method) {
    ensure(s.checks_signatures && s.has(Fork::Deneb) && s.slots_per_epoch &&
               s.fork_at(slot / s.slots_per_epoch) == s.fork,
           "expected a Deneb or later block");
    ensure(keys.size() <= 128 && keys.size() <= s.max_blob_commitments_per_block &&
               keys.size() <= s.max_blobs(slot / s.slots_per_epoch),
           "too many pool commitments");
    bool modern = s.has(Fork::Fulu), amsterdam = s.has(Fork::Gloas);
    ensure(s.field_elements_per_blob == 4096 &&
               (!modern || (s.field_elements_per_cell == 64 && s.field_elements_per_ext_blob == 8192 &&
                            s.cells_per_ext_blob == 128 && s.number_of_columns == 128)),
           "unsupported KZG pool dimensions");
    ensure(modern || indices.empty(), "cell request before Fulu");
    auto requested = modern ? selected(indices) : std::vector<u64>{};
    BlobLookup out;
    if (keys.empty())
        return out;
    if (method == BlobMethod::Auto) {
        if (!modern)
            method = BlobMethod::V1;
        else if (amsterdam && available[4] && (!indices.empty() || (!available[2] && !available[3])))
            method = BlobMethod::V4;
        else if (available[3] && (amsterdam || !available[2]))
            method = BlobMethod::V3;
        else
            method = BlobMethod::V2;
    }
    unsigned version = static_cast<unsigned>(method);
    ensure(version >= 1 && version <= 4 && (version == 1) == !modern && (version != 4 || amsterdam),
           "wrong pool version for fork");
    ensure(available[version], "missing Engine blob capability");
    out.method = method;
    out.indices = version == 2 || version == 3 ? selected({}) : std::move(requested);
    out.rows.resize(keys.size());
    Bytes<16> mask{};
    for (u64 j : out.indices)
        mask[j / 8] |= u8(1u << (j % 8));
    std::vector<Root> hashes;
    hashes.reserve(keys.size());
    for (const auto &key : keys)
        hashes.push_back(versioned_hash(key));
    // A V4 reply for 128 hashes x 128 cells would exceed the transport's
    // 64 MiB limit. Bound each read to 8,192 pairs (about 33 MiB in JSON).
    const usize batch = version == 4 ? std::min<usize>(128, 8192 / out.indices.size()) : 128;
    for (usize start = 0; start < keys.size(); start += batch) {
        auto count = std::min(batch, keys.size() - start);
        const auto result = query(version, std::span(hashes).subspan(start, count), mask);
        if (result.is_null()) {
            ensure(version != 1, "unexpected null V1 pool result");
            out.unavailable = true;
            for (auto &row : out.rows)
                row.reset();
            return out;
        }
        ensure(result.is_array() && result.size() == count, "wrong pool row count");
        parallel_for(count, [&](usize lo, usize hi) {
            for (usize j = lo; j < hi; ++j) {
                const auto &row = result[j];
                if (row.is_null()) {
                    ensure(version != 2, "unexpected V2 missing row");
                    continue;
                }
                out.rows[start + j] = decode_row(row, version, out.indices.size(), keys[start + j], kzg);
            }
        });
    }
    if (modern)
        verify_cells(s, slot, out, keys, kzg);
    return out;
}

PoolColumns BlobPool::columns(const Spec &s, const BeaconBlock &block, const Root &root, const Kzg &kzg,
                              std::span<const u64> indices, BlobMethod method) {
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    check_column_block(s, block, root, keys.size());
    auto data = get(s, block.slot, keys, kzg, indices, method);
    PoolColumns out;
    out.group = {root, block.slot};
    out.method = data.method;
    out.unavailable = data.unavailable;
    for (usize j = 0; j < data.indices.size(); ++j) {
        auto index = data.indices[j];
        if (!indices.empty() && std::ranges::find(indices, index) == indices.end())
            continue;
        auto bitmap = Bits<Shape::Column>::zeros(keys.size());
        DataColumnSidecar column;
        column.index = index;
        column.slot = block.slot;
        column.beacon_block_root = root;
        for (usize i = 0; i < data.rows.size(); ++i) {
            auto &row = data.rows[i];
            if (!row || !row->cells[j])
                continue;
            bitmap.set(i, true);
            auto &hit = *row->cells[j];
            column.column.push_back(std::move(hit.cell));
            column.kzg_proofs.push_back(hit.proof);
        }
        if (column.column.empty())
            out.missing.push_back(index);
        else if (column.column.size() == keys.size())
            out.complete.push_back(std::move(column));
        else
            out.partial.emplace(index,
                                PartialDataColumnSidecar{.cells_present_bitmap = std::move(bitmap),
                                                         .partial_column = std::move(column.column),
                                                         .kzg_proofs = std::move(column.kzg_proofs)});
    }
    return out;
}
} // namespace cl
