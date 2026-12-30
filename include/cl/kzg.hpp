// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "sidecars.hpp"
#include <filesystem>
#include <memory>
namespace cl {
class Kzg {
    struct Data;
    std::unique_ptr<Data> data;

  public:
    explicit Kzg(const std::filesystem::path &);
    explicit Kzg(Buffer trusted_setup);
    ~Kzg();
    struct Extension {
        Pubkey commitment;
        std::vector<Cell> cells;
        std::vector<Pubkey> proofs;
    };
    Extension extend_blob(View, bool with_proofs = true) const;
    struct Recovered {
        Extension row;
        Buffer blob;
    };
    // Low-level c-kzg adapter. The caller must first authenticate the cells.
    // Supply 64..128 distinct column indices, strictly increasing.
    Recovered recover_cells(std::span<const u64> indices, std::span<const View> cells) const;
    bool blob(const BlobSidecar &) const;
    bool column(const Spec &, const DataColumnSidecar &, std::span<const Pubkey>) const;
    // All supplied columns must use the same ordered commitments. The caller
    // checks the block association and which indices are required.
    bool columns(const Spec &, std::span<const DataColumnSidecar>, std::span<const Pubkey>) const;
};
} // namespace cl
