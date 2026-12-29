// SPDX-License-Identifier: GPL-3.0-only
#include "cl/kzg.hpp"
#include "cl/io.hpp"
#include <ckzg.h>
#include <cstdio>
namespace cl {
struct Kzg::Data {
    KZGSettings settings{};
};
Kzg::Kzg(const std::filesystem::path &path) : data(std::make_unique<Data>()) {
    // Use the same pinned Ethereum ceremony transcript on all networks.
    const auto bytes = read_file(path);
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
    if (!column_dimensions(s, c, keys.size()) ||
        (!s.has(Fork::Gloas) && !std::ranges::equal(c.kzg_commitments.items(), keys)))
        return false;
    std::vector<::Cell> cells(keys.size());
    std::vector<Bytes48> commitments(keys.size()), proofs(keys.size());
    std::vector<uint64_t> indices(keys.size(), c.index);
    for (usize i = 0; i < keys.size(); ++i) {
        if (c.column[i].size() != BYTES_PER_CELL)
            return false;
        std::memcpy(cells[i].bytes, c.column[i].items().data(), BYTES_PER_CELL);
        commitments[i] = std::bit_cast<Bytes48>(keys[i]);
        proofs[i] = std::bit_cast<Bytes48>(c.kzg_proofs[i]);
    }
    bool ok = false;
    return verify_cell_kzg_proof_batch(&ok, commitments.data(), indices.data(), cells.data(),
                                       proofs.data(), cells.size(), &data->settings) == C_KZG_OK &&
           ok;
}
} // namespace cl
