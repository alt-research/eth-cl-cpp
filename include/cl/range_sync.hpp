// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "node.hpp"
#include "reqresp.hpp"
#include "sidecars.hpp"
#include <bitset>

namespace cl {
class Kzg;
using CustodyMask = std::bitset<follow_column_limit>;
inline CustodyMask custody_mask(const Spec &s, Root discovery_id, u64 group_count) {
    ensure(s.number_of_columns == follow_column_limit, "custody selection needs 128 columns");
    // Discovery encodes uint256 in big-endian order. Fulu hashes SSZ bytes.
    std::ranges::reverse(discovery_id);
    CustodyMask mask;
    for (auto group : custody_groups(s, discovery_id, group_count))
        for (auto index : custody_columns(s, group))
            mask.set(index);
    return mask;
}
std::optional<ColumnSelection> custody_selection(const CustodyMask &);
// Derive one complete selection from a signed record's custody count.
// The discovery node ID is in network byte order. Return no selection
// when this peer alone cannot supply 64 distinct columns.
std::optional<ColumnSelection> custody_selection(const Spec &, Root discovery_id, u64 group_count);
// One negotiated request and zero or more complete response chunks. The
// exchange returns on clean EOF and propagates all I/O and callback errors.
using RangeExchange = std::function<void(rpc::Protocol, View, const std::function<void(View)> &receive)>;
// A reset, GOAWAY or Goodbye before any response byte. Decoding errors,
// partial responses and generic I/O failures must never use this signal.
struct RangeDisconnected : Invalid {
    using Invalid::Invalid;
};
// TCP connect was refused or timed out before protocol negotiation.
// Never classify socket setup, Noise, or later stream I/O as a failed dial.
struct RangeConnectUnavailable : Invalid {
    using Invalid::Invalid;
};
// The TCP endpoint closed before returning even the first byte of the
// plaintext multistream greeting. Never covers a partial token or Noise.
struct RangeGreetingClosed : Invalid {
    using Invalid::Invalid;
};
// Every dedicated proof service was unreachable, declined or disconnected.
// Never emitted for a failed proof validation or unclassified I/O error.
struct ProofPeersExhausted : Invalid {
    using Invalid::Invalid;
};
struct RangeTarget {
    u64 slot;
    Root block, state;
};
struct RangeSyncOptions {
    fs::path output, archive_dir;
    u64 max_gap = 8192, slots_per_request = 16;
    usize max_buffered_bytes = 64u << 20;
    Execution execute;
    NotifyForkchoice notify;
    // Exchange Status and require the remote tip to equal the trusted target.
    bool check_status = false;
    // Resolve the selected ancestry first via descending BlocksByHead responses.
    bool by_head = false;
    fs::path post_block_state;
    // A borrowed setup enables mandatory columns for blob-bearing Fulu
    // blocks and selected Gloas+ payloads. Keep it alive through sync_range.
    const Kzg *require_columns = nullptr;
    // Additional, ordered providers for ColumnsByRoot only. Each is tried
    // at most once per batch, after the primary. Signal a failed exchange
    // with Invalid. Other exceptions abort the replay.
    static constexpr usize max_column_peers = 7;
    std::vector<RangeExchange> column_peers;
    // An independent clock enables Status even if check_status is false.
    // A peer may be ahead of the target, up to this absolute slot.
    std::optional<u64> current_slot;
    // Ordered BlocksByHead fallbacks after the selected primary.
    // Each provider gets one attempt per missing root.
    static constexpr usize max_head_peers = 7;
    std::vector<RangeExchange> head_peers;
    // Ordered PayloadsByRoot fallbacks for selected bids only. One attempt
    // per provider per batch, including the primary. Signal a failed stream
    // with Invalid. State, signature and execution errors remain fatal.
    static constexpr usize max_envelope_peers = 7;
    std::vector<RangeExchange> envelope_peers;
    // Forward BlocksByRange only. Each eligible provider gets one attempt
    // at a given starting slot. These callbacks never receive Status.
    static constexpr usize max_range_peers = 7;
    std::vector<RangeExchange> range_peers;
    // When set, require_columns must be supplied. The C++ API accepts
    // strictly increasing indices. The CLI parser normalizes its input.
    std::optional<ColumnSelection> column_indices;
    // Ordered alternatives selected by Status. Supplying these implies
    // check_status. With a signed target the first data provider may hand
    // off once before the first forward response, except in split mode.
    static constexpr usize max_sync_peers = 7;
    // A larger pool is allowed only with on-demand Fulu custody reserves.
    // Counts here exclude the primary exchange.
    static constexpr usize max_deferred_peers = 63;
    std::vector<RangeExchange> sync_peers;
    // Optional live clock instead of a fixed current_slot. Sample again
    // when Status arrives, rejecting rollback or a change of network digest.
    std::function<u64()> slot_clock;
    // Optional dedicated SSZ column service. The block peer still supplies
    // the signed branch. The size bound includes the SSZ list offsets.
    std::function<Buffer(const Root &, std::span<const u64>, usize)> column_source;
    // Use a verified sync committee update instead of caller-supplied
    // target roots. Each mode requires a clock and an empty RangeTarget.
    bool peer_finality = false;
    // Replay through the sync committee's attested header. This is a
    // candidate head only and cannot drive an Engine fork-choice update.
    bool attested_head = false;
    // Inclusive limit at proof selection, measured against the trusted
    // clock. Never use the peer's advertised head as a freshness signal.
    std::optional<u64> max_attested_lag;
    // Also save the proven finalized post-state for a later restart.
    // Both paths must be new and distinct in attested mode.
    fs::path finalized_output;
    // A continuation must advance both the finalized anchor and the
    // previous candidate. Check this before requesting any blocks.
    std::optional<u64> previous_attested_slot;
    FinalityReader read_finality;
    // In split mode reserve the first proof_peers identities for Status
    // and LightFinality only. Never request data from an unused proof peer.
    bool split_finality = false;
    usize proof_peers = 1;
    // Recover an incomplete HTTP selection only from verified parity.
    // Requires space for all 64 columns in one batch.
    bool recover_columns = false;
    // One selection per Status candidate in primary then fallback order.
    // A change of data peer before the first block also changes the indices.
    std::vector<ColumnSelection> peer_column_indices;
    // Signed custody advertisements, one per Status candidate. A range
    // may require several compatible peers to cover a single selection.
    std::vector<CustodyMask> peer_custody;
    // After a clean, short by-root response, ask fresh Status peers
    // only for the selected indices that are still missing. A disconnect
    // before any response bytes can replace a sole full provider.
    bool retry_columns = false;
    // Forward Fulu only. Request at most this many consecutive slots of
    // columns per stream. Zero keeps per-block requests by root.
    u64 column_range_slots = 0;
    // Preflight additional Status peers that can replace the data source.
    // Retry a failed forward RPC on the next provider, retaining
    // the original proof, target, selection and completed replay.
    bool retry_ranges = false;
    // With retries enabled, negotiate each reserve only after the previous
    // provider fails. When no full reserve remains, unused custodians
    // may jointly replace the entire original selection. Never advertise
    // a partially replayed checkpoint.
    bool defer_reserves = false;
    // Rejected Status and staged range exchanges, including the last
    // failure when no replacement remains. Slot and count are zero for Status.
    std::function<void(usize, rpc::Protocol, u64, u64, std::string_view)> rejected_peer;
    // Optional exclusive cache for sequential replays. Taken after Status
    // selection and returned on successful commit. A failure can clear it.
    SignerPoints *signers = nullptr;
};
struct RangeSyncResult {
    BeaconState state;
    usize blocks, envelopes, requests, peak_buffered_bytes;
    usize verified_columns = 0, column_requests = 0;
    usize column_fallbacks = 0, rejected_column_responses = 0;
    usize head_requests = 0, head_fallbacks = 0, rejected_head_responses = 0;
    usize envelope_requests = 0, envelope_fallbacks = 0, rejected_envelope_responses = 0;
    usize range_requests = 0, range_fallbacks = 0, rejected_range_responses = 0;
    // Zero denotes the original exchange. Alternatives are numbered from one.
    usize status_requests = 0, selected_peer = 0;
    std::optional<ProvenFinality> finality;
    std::optional<usize> finality_peer;
    std::optional<ColumnSelection> custody_indices;
    std::vector<usize> custody_providers;
    // In retry_ranges mode, indexed by Status candidate.
    struct Contribution {
        usize blocks = 0, columns = 0;
    };
    std::vector<Contribution> contributions;
    std::optional<RangeTarget> attested;
};
// Replay a branch into a private state. Publish only after checking the
// requested slot and both independently supplied target roots.
RangeSyncResult sync_range(const Spec &, BeaconState, const Root &trusted_state, RangeTarget,
                           const RangeExchange &, const RangeSyncOptions & = {});
} // namespace cl
