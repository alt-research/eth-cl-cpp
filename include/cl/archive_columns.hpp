// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "column_responder.hpp"
#include <limits>

namespace cl {
class ArchiveResponder;
// Read bounded, unpadded SLOT.ssz lists relative to an open directory.
// This checks framing and uniqueness. Callers must still authenticate the
// columns against the verified block and check every KZG proof.
class ArchiveColumnFiles {
    int directory;

  public:
    explicit ArchiveColumnFiles(fs::path);
    ~ArchiveColumnFiles();
    ArchiveColumnFiles(const ArchiveColumnFiles &) = delete;
    ArchiveColumnFiles &operator=(const ArchiveColumnFiles &) = delete;
    Seq<DataColumnSidecar, Shape::Columns> load(const Spec &, const BeaconState &,
                                                const Root &verified_head,
                                                usize max_blobs = std::numeric_limits<usize>::max(),
                                                const SignedBeaconBlock *fulu_block = nullptr) const;
};

// Load custody for a trusted anchor and its verified child post-states, in
// order. Only publish the responder after the entire archive replay succeeds.
// Files are unpadded decimal SLOT.ssz Beacon API lists. Missing files mean
// no custody at that slot. All responses use the checked in-memory copy.
class ArchiveColumns {
    ColumnResponder store;
    const Kzg &kzg;
    ArchiveColumnFiles files;

  public:
    static constexpr usize default_bytes = 64u << 20;
    static constexpr usize max_bytes = 512u << 20;
    ArchiveColumns(const Spec &, const Root &genesis, fs::path directory, const Kzg &,
                   usize byte_limit = default_bytes);
    ArchiveColumns(const ArchiveColumns &) = delete;
    ArchiveColumns &operator=(const ArchiveColumns &) = delete;
    // Only a signed replay supplies the block bytes required for Fulu custody.
    void add(const Spec &, const BeaconState &, const Root &verified_head, View signed_block = {});
    void respond(const ArchiveResponder &, rpc::Protocol, View,
                 const std::function<void(View)> &send) const;
};
} // namespace cl
