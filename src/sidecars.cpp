// SPDX-License-Identifier: GPL-3.0-only
// Deneb p2p-interface and Fulu das-core. See NOTICE for eth-cl-rattle.
#include "cl/sidecars.hpp"
#include "cl/support.hpp"
#include <numeric>
namespace cl {
namespace {
void validate_groups(const Spec &s) {
    auto n = s.number_of_custody_groups;
    ensure(n && n <= s.number_of_columns && s.number_of_columns % n == 0, "invalid custody parameters");
}
} // namespace
u64 validator_custody_requirement(const Spec &s, std::span<const u64> balances) {
    validate_groups(s);
    ensure(s.balance_per_additional_custody_group > 0, "invalid custody balance");
    u64 total = 0;
    for (auto value : balances)
        total = saturating_add(total, value);
    return std::min(
        s.number_of_custody_groups,
        std::max(s.validator_custody_requirement, total / s.balance_per_additional_custody_group));
}
std::vector<u64> custody_groups(const Spec &s, Root id, u64 count) {
    validate_groups(s);
    const auto n = s.number_of_custody_groups;
    ensure(count <= n, "custody group count exceeds network limit");
    std::vector<u64> result;
    result.reserve(count);
    if (count == n) {
        result.resize(n);
        std::iota(result.begin(), result.end(), 0ULL);
        return result;
    }
    std::vector<bool> seen(n);
    while (result.size() < count) {
        auto digest = sha256(id);
        u64 value;
        std::memcpy(&value, digest.data(), sizeof(value));
        const auto group = value % n;
        if (!seen[group]) {
            seen[group] = true;
            result.push_back(group);
        }
        for (auto &byte : id)
            if (++byte != 0)
                break;
    }
    std::sort(result.begin(), result.end());
    return result;
}
std::vector<u64> custody_columns(const Spec &s, u64 group) {
    validate_groups(s);
    ensure(group < s.number_of_custody_groups, "custody group out of bounds");
    std::vector<u64> result(s.number_of_columns / s.number_of_custody_groups);
    for (usize i = 0; i < result.size(); ++i)
        result[i] = group + i * s.number_of_custody_groups;
    return result;
}
bool blob_included(const Spec &s, const BlobSidecar &b) {
    if (!s.has(Fork::Deneb) || s.has(Fork::Fulu) || b.index >= s.max_blob_commitments_per_block)
        return false;
    // BeaconBlockBody field 11, the list length mix-in, then the leaf path.
    auto depth = std::bit_width(s.max_blob_commitments_per_block - 1) + 1;
    if (depth > 59)
        return false;
    return is_valid_branch(hash_tree_root(s, b.kzg_commitment), b.kzg_commitment_inclusion_proof.items(),
                           4 + depth, (u64(11) << depth) + b.index,
                           b.signed_block_header.message.body_root);
}
bool column_included(const Spec &s, const DataColumnSidecar &c) {
    return s.has(Fork::Fulu) && !s.has(Fork::Gloas) &&
           is_valid_branch(hash_tree_root(s, c.kzg_commitments),
                           c.kzg_commitments_inclusion_proof.items(), 4, 11,
                           c.signed_block_header.message.body_root);
}
usize fulu_column_sidecar_width(const Spec &s, const Root &root, u64 slot, usize commitments) {
    ensure(root != Root{}, "expected an authenticated Fulu column block");
    return fulu_column_sidecar_width(s, slot, commitments);
}
usize fulu_column_sidecar_width(const Spec &s, u64 slot, usize commitments) {
    ensure(s.checks_signatures && s.fork == Fork::Fulu && s.slots_per_epoch && slot &&
               s.fork_at(slot / s.slots_per_epoch) == Fork::Fulu,
           "expected an authenticated Fulu column block");
    ensure(s.number_of_columns == 128 && s.cells_per_ext_blob == 128 &&
               s.field_elements_per_blob == 4096 && s.field_elements_per_ext_blob == 8192 &&
               s.field_elements_per_cell == 64 && s.kzg_commitments_inclusion_proof_depth == 4,
           "unsupported KZG column dimensions");
    ensure(commitments && commitments <= s.max_blob_commitments_per_block &&
               commitments <= s.max_blobs(slot / s.slots_per_epoch),
           "invalid column commitment count");
    // Index, three offsets, signed header, four siblings, then cells, keys and proofs.
    constexpr usize fixed = 8 + 3 * 4 + 208 + 4 * 32, row = 2048 + 48 + 48;
    ensure(commitments <= ((64u << 20) - fixed) / row, "oversized Fulu column");
    const auto width = fixed + row * commitments;
    ensure(width <= s.max_payload_size, "wrong Fulu column size");
    return width;
}
bool column_dimensions(const Spec &s, const DataColumnSidecar &c, usize commitments) {
    if (!s.has(Fork::Fulu) || c.index >= s.number_of_columns || commitments == 0 ||
        commitments != c.column.size() || commitments != c.kzg_proofs.size())
        return false;
    if (s.has(Fork::Gloas))
        return true;
    return commitments == c.kzg_commitments.size() &&
           commitments <=
               s.blob_parameters(c.signed_block_header.message.slot / s.slots_per_epoch).second;
}
} // namespace cl
