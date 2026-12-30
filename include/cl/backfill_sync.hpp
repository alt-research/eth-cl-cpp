// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "backfill.hpp"
#include "range_sync.hpp"

namespace cl {
struct BackfillOptions {
    // Every accepted SSZ chunk spends this shared allowance, even if its
    // stream is discarded. Callers can lower, but never raise, the limit.
    static constexpr usize byte_limit = 64u << 20;
    usize max_bytes = byte_limit;
    // Extra providers for just the named method. Invalid signals a failed
    // exchange. Registry, ancestry and envelope verification remain fatal.
    std::vector<RangeExchange> head_peers, envelope_peers;
};
struct BackfillAttempts {
    u64 requests{}, fallbacks{}, rejected{};
};
struct BackfillResult {
    u64 verified{}, unavailable{}, skipped{}, oldest_slot{}, requests{};
    Root oldest_root{};
    BackfillAttempts heads{}, envelopes{};
};

// Authenticate the registry and check the trusted child against its retained
// history. Older child roots must be obtained independently by the caller.
void check_backfill_anchor(const Spec &, const BeaconState &, const Root &trusted_state, u64 child_slot,
                           const Root &trusted_child);
void check_skipped_bid(const Spec &, const BeaconBlock &parent, const BeaconBlock &child,
                       const Root &trusted_child);

// Walk 1..127 parent links, excluding the trusted child from the count.
// The budget covers uncompressed signed block and envelope SSZ. Additional
// providers are bounded by the corresponding RangeSyncOptions peer limits.
// Block messages are authenticated by ancestry, not proposer signatures.
// Return only after every selected envelope and every stream has passed.
[[nodiscard]] BackfillResult sync_backfill(const Spec &, const BeaconState &, const Root &trusted_state,
                                           const Root &trusted_child, u64 parent_count,
                                           const RangeExchange &, const BackfillOptions & = {});
} // namespace cl
