// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "column_responder.hpp"

namespace cl {
class ArchiveResponder;
// Load custody for a trusted anchor and its verified child post-states, in
// order. Only publish the responder after the entire archive replay succeeds.
// Files are unpadded decimal SLOT.ssz Beacon API lists. Missing files mean
// no custody at that slot. All responses use the checked in-memory copy.
class ArchiveColumns {
    ColumnResponder store;
    const Kzg &kzg;
    int directory;

  public:
    ArchiveColumns(const Spec &, const Root &genesis, fs::path directory, const Kzg &);
    ~ArchiveColumns();
    ArchiveColumns(const ArchiveColumns &) = delete;
    ArchiveColumns &operator=(const ArchiveColumns &) = delete;
    void add(const Spec &, const BeaconState &, const Root &verified_head);
    void respond(const ArchiveResponder &, rpc::Protocol, View,
                 const std::function<void(View)> &send) const;
};
} // namespace cl
