// SPDX-License-Identifier: GPL-3.0-only
#include "cl/column_subset.hpp"

namespace cl {
void verify_column_subset(const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> commitments,
                          std::span<const u64> requested, View response_ssz, const Kzg &kzg) {
    ensure(s.checks_signatures && s.has(Fork::Gloas) && s.slots_per_epoch && slot && root != Root{} &&
               s.fork_at(slot / s.slots_per_epoch) == s.fork,
           "expected an authenticated Gloas or later column block");
    ensure(s.number_of_columns == 128 && s.cells_per_ext_blob == 128 &&
               s.field_elements_per_blob == 4096 && s.field_elements_per_ext_blob == 8192 &&
               s.field_elements_per_cell == 64,
           "unsupported KZG column dimensions");
    ensure(!commitments.empty() && commitments.size() <= s.max_blob_commitments_per_block &&
               commitments.size() <= s.max_blobs(slot / s.slots_per_epoch),
           "invalid column commitment count");
    std::array<bool, 128> wanted{};
    ensure(!requested.empty() && requested.size() <= wanted.size(), "invalid column request count");
    for (auto index : requested) {
        ensure(index < wanted.size() && !wanted[index], "invalid or repeated column request index");
        wanted[index] = true;
    }

    // List offsets are four bytes each. A Gloas sidecar has a 56-byte
    // fixed section followed by one cell and one proof per commitment.
    constexpr usize limit = 64u << 20, pair_bytes = 2048 + 48;
    ensure(commitments.size() <= limit / pair_bytes && response_ssz.size() <= limit,
           "oversized column subset response");
    const auto width = 56 + pair_bytes * commitments.size();
    ensure(width <= s.max_payload_size && response_ssz.size() == requested.size() * (4 + width),
           "wrong column subset response size");
    const auto columns = decode<Seq<DataColumnSidecar, Shape::Columns>>(s, response_ssz);
    ensure(columns.size() == requested.size(), "wrong column subset count");
    for (const auto &c : columns) {
        ensure(c.slot == slot && c.beacon_block_root == root, "column belongs to another block");
        ensure(column_dimensions(s, c, commitments.size()), "wrong column subset dimensions");
        ensure(wanted[c.index], "unrequested or repeated column response");
        wanted[c.index] = false;
    }
    // Establish the exact set and block association before starting proof work.
    parallel_for(columns.size(), [&](usize lo, usize hi) {
        if (lo < hi)
            ensure(kzg.columns(s, std::span(columns.items()).subspan(lo, hi - lo), commitments),
                   "invalid column subset KZG proof");
    });
}
} // namespace cl
