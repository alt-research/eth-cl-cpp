// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/column_subset.hpp"
#include "cl/node.hpp"
#include <iostream>

namespace cl {
// The fetch callback can change at every checkpoint as prefetch queues
// start and drain. Its containing Chain must outlive this verifier.
inline CheckColumns require_columns(const FetchByRoot &fetch, std::shared_ptr<Kzg> kzg) {
    std::array<u64, follow_column_count> indices{};
    for (usize i = 0; i < indices.size(); ++i)
        indices[i] = i;
    return [&fetch, indices, kzg = std::move(kzg)](
               const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> commitments,
               const SignedBeaconBlockHeader *fulu, const ColumnSink &save) {
        ensure(bool(fetch), "missing data column source");
        auto data = fetch(slot, root);
        ensure(!data.empty(), "required data columns unavailable");
        auto columns = verify_column_subset(s, root, slot, commitments, indices, data, *kzg, fulu);
        if (save)
            save(columns.items());
        std::cout << "verified_columns " << slot << " " << hex(root) << " count " << indices.size()
                  << " blobs " << commitments.size() << "\n";
    };
}
} // namespace cl
