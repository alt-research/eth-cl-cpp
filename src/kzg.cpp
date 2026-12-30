// SPDX-License-Identifier: GPL-3.0-only
#include "cl/kzg.hpp"
#include "cl/io.hpp"
#include <ckzg.h>
#include <cstdio>
namespace cl {
struct Kzg::Data {
    KZGSettings settings{};
};
Kzg::Kzg(const std::filesystem::path &path) : Kzg(read_file(path)) {}
Kzg::Kzg(Buffer bytes) : data(std::make_unique<Data>()) {
    // Use the same pinned Ethereum ceremony transcript on all networks.
    ensure(hex(sha256(bytes)) == "0xd39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7",
           "wrong KZG trusted setup");
    auto close = [](FILE *file) { std::fclose(file); };
    std::unique_ptr<FILE, decltype(close)> file(std::tmpfile(), close);
    ensure(file && std::fwrite(bytes.data(), 1, bytes.size(), file.get()) == bytes.size(),
           "cannot stage trusted setup");
    std::rewind(file.get());
    ensure(load_trusted_setup_file(&data->settings, file.get(), 0) == C_KZG_OK,
           "invalid KZG trusted setup");
}
Kzg::~Kzg() {
    free_trusted_setup(&data->settings);
}
namespace {
Kzg::Extension extension(const KZGCommitment &key, std::span<const ::Cell> cells,
                         std::span<const KZGProof> proofs) {
    Kzg::Extension out;
    out.commitment = std::bit_cast<Pubkey>(key);
    out.cells.reserve(cells.size());
    out.proofs.reserve(proofs.size());
    for (auto &cell : cells)
        out.cells.emplace_back(Buffer(std::begin(cell.bytes), std::end(cell.bytes)));
    for (auto &proof : proofs)
        out.proofs.push_back(std::bit_cast<Pubkey>(proof));
    return out;
}
} // namespace
Kzg::Extension Kzg::extend_blob(View bytes, bool with_proofs) const {
    ensure(bytes.size() == BYTES_PER_BLOB, "wrong blob length");
    auto input = std::make_unique<::Blob>();
    std::memcpy(input->bytes, bytes.data(), bytes.size());
    std::vector<::Cell> cells(CELLS_PER_EXT_BLOB);
    std::vector<Bytes48> proofs(with_proofs ? cells.size() : 0);
    KZGCommitment key;
    ensure(blob_to_kzg_commitment(&key, input.get(), &data->settings) == C_KZG_OK, "invalid blob");
    ensure(compute_cells_and_kzg_proofs(cells.data(), with_proofs ? proofs.data() : nullptr, input.get(),
                                        &data->settings) == C_KZG_OK,
           "cell generation failed");
    return extension(key, cells, proofs);
}
Kzg::Recovered Kzg::recover_cells(std::span<const u64> indices, std::span<const View> supplied) const {
    ensure(indices.size() == supplied.size() && indices.size() >= CELLS_PER_BLOB &&
               indices.size() <= CELLS_PER_EXT_BLOB,
           "wrong recovery cell count");
    std::vector<::Cell> input(indices.size());
    for (usize i = 0; i < indices.size(); ++i) {
        ensure(indices[i] < CELLS_PER_EXT_BLOB && (!i || indices[i] > indices[i - 1]),
               "invalid recovery index order");
        ensure(supplied[i].size() == BYTES_PER_CELL, "wrong recovery cell length");
        std::memcpy(input[i].bytes, supplied[i].data(), BYTES_PER_CELL);
    }
    std::vector<::Cell> cells(CELLS_PER_EXT_BLOB);
    std::vector<KZGProof> proofs(cells.size());
    ensure(recover_cells_and_kzg_proofs(cells.data(), proofs.data(), indices.data(), input.data(),
                                        input.size(), &data->settings) == C_KZG_OK,
           "column recovery failed");

    // The first half of an extended blob holds the original blob in wire order.
    auto blob = std::make_unique<::Blob>();
    for (usize i = 0; i < CELLS_PER_BLOB; ++i)
        std::memcpy(blob->bytes + i * BYTES_PER_CELL, cells[i].bytes, BYTES_PER_CELL);
    KZGCommitment key;
    ensure(blob_to_kzg_commitment(&key, blob.get(), &data->settings) == C_KZG_OK,
           "invalid recovered blob");
    return {extension(key, cells, proofs), Buffer(std::begin(blob->bytes), std::end(blob->bytes))};
}
bool Kzg::blob(const BlobSidecar &b) const {
    if (b.blob.size() != BYTES_PER_BLOB)
        return false;
    auto input = std::make_unique<::Blob>();
    std::memcpy(input->bytes, b.blob.items().data(), BYTES_PER_BLOB);
    auto commitment = std::bit_cast<Bytes48>(b.kzg_commitment);
    auto proof = std::bit_cast<Bytes48>(b.kzg_proof);
    bool ok = false;
    return verify_blob_kzg_proof(&ok, input.get(), &commitment, &proof, &data->settings) == C_KZG_OK &&
           ok;
}
bool Kzg::column(const Spec &s, const DataColumnSidecar &c, std::span<const Pubkey> keys) const {
    return columns(s, {&c, 1}, keys);
}
bool Kzg::columns(const Spec &s, std::span<const DataColumnSidecar> input,
                  std::span<const Pubkey> keys) const {
    if (input.empty() || input.size() > CELLS_PER_EXT_BLOB || keys.empty() ||
        keys.size() > s.max_blob_commitments_per_block)
        return false;
    for (const auto &c : input)
        if (!column_dimensions(s, c, keys.size()) || c.index >= CELLS_PER_EXT_BLOB ||
            (!s.has(Fork::Gloas) && !std::ranges::equal(c.kzg_commitments.items(), keys)))
            return false;
    // Amortize the c-kzg call across the worker's columns. Bound scratch
    // space to 512 cells (1 MiB of cell data) or one whole column.
    const auto width = std::min(input.size(), std::max<usize>(1, 512 / keys.size()));
    std::vector<::Cell> cells(width * keys.size());
    std::vector<Bytes48> commitments(cells.size()), proofs(cells.size());
    std::vector<uint64_t> indices(cells.size());
    while (!input.empty()) {
        auto part = input.first(std::min(width, input.size()));
        usize pos = 0;
        for (const auto &c : part)
            for (usize i = 0; i < keys.size(); ++i, ++pos) {
                if (c.column[i].size() != BYTES_PER_CELL)
                    return false;
                std::memcpy(cells[pos].bytes, c.column[i].items().data(), BYTES_PER_CELL);
                commitments[pos] = std::bit_cast<Bytes48>(keys[i]);
                proofs[pos] = std::bit_cast<Bytes48>(c.kzg_proofs[i]);
                indices[pos] = c.index;
            }
        bool ok = false;
        if (verify_cell_kzg_proof_batch(&ok, commitments.data(), indices.data(), cells.data(),
                                        proofs.data(), pos, &data->settings) != C_KZG_OK ||
            !ok)
            return false;
        input = input.subspan(part.size());
    }
    return true;
}
} // namespace cl
