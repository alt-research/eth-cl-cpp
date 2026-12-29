// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "kzg.hpp"
#include "node.hpp"
#include <json.hpp>
#include <map>

namespace cl {
enum class BlobMethod : unsigned { Auto, V1, V2, V3, V4 };
struct PoolCell {
    Cell cell;
    Pubkey proof;
};
struct PoolBlob {
    Buffer blob;                      // Full bytes for V1, V2, V3.
    std::optional<Pubkey> blob_proof; // V1 only.
    // V2/V3 have all 128 cells. V4 is indexed by BlobLookup::indices.
    std::vector<std::optional<PoolCell>> cells;
};
struct BlobLookup {
    BlobMethod method{};
    bool unavailable = false; // A top-level null, including any V2 miss.
    std::vector<u64> indices;
    std::vector<std::optional<PoolBlob>> rows; // Original commitment order.
};
struct PoolColumns {
    BlobMethod method{};
    bool unavailable = false;
    PartialDataColumnGroupId group{};
    std::vector<DataColumnSidecar> complete;
    std::map<u64, PartialDataColumnSidecar> partial;
    std::vector<u64> missing;
};

// One authenticated, read-only Engine session. Use serially. A nonempty
// index list requests specific columns for V4. An empty list selects all.
class BlobPool {
    std::array<bool, 5> available{};
    std::function<nlohmann::json(unsigned, std::span<const Root>, const Bytes<16> &)> query;

  public:
    explicit BlobPool(const Options &);
    BlobPool(const BlobPool &) = delete;
    BlobPool &operator=(const BlobPool &) = delete;
    // The caller must obtain commitments from a verified block. V2/V3 return
    // all cells even when the requested indices are a subset.
    BlobLookup get(const Spec &, u64 slot, std::span<const Pubkey>, const Kzg &,
                   std::span<const u64> indices = {}, BlobMethod = BlobMethod::Auto);
    // Gloas and later. Only complete columns may be used as full sidecars.
    PoolColumns columns(const Spec &, const BeaconBlock &, const Root &verified_block_root, const Kzg &,
                        std::span<const u64> indices = {}, BlobMethod = BlobMethod::Auto);
};
} // namespace cl
