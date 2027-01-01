// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "column_selection.hpp"
#include "transition.hpp"
#include "io.hpp"
#include <functional>
#include <memory>
#include <string>
#include <vector>
namespace cl {
// Legacy registrations use 36 bytes per key instead of 40. Require an
// explicit opt-in and the matching network before decoding a checkpoint.
inline void enable_hegota_devnet_0(Spec &s) {
    ensure(s.version(Fork::Heze) == Bytes<4>{0x90, 0x38, 0x95, 0x25} && s.start_of(Fork::Heze) == 20,
           "expected the Hegota devnet 0 config");
    s.hegota_devnet_0 = true;
}
struct ProvenFinality {
    BeaconBlockHeader header;
    u64 signature_slot;
    usize participants;
};
// Constructed by the signed light client verifier. Each poll uses the
// committees in the last authenticated state, including after a restart.
using FinalityReader =
    std::function<ProvenFinality(const Spec &, const BeaconState &, const Root &)>;
FinalityReader finality_reader(const std::string &source, const std::string &proof_source);
struct Options {
    std::string source, engine;
    fs::path secret, output, envelopes, archive_dir;
    bool quiet = false, watch = false, by_root = false, trace_payloads = false,
         update_forkchoice = false;
    std::optional<u64> bogota_time, prefetch;
    static constexpr u64 max_prefetch = 8;
    std::optional<u64> ancestry_prefetch;
    std::optional<u64> envelope_prefetch;
    static constexpr u64 max_envelope_prefetch = 4;
    std::optional<u64> column_prefetch;
    // One-shot follow can stop at an exact canonical finalized header.
    std::optional<u64> finalized_slot;
    bool retry_envelopes = false;
    bool retry_root_reads = false;
    static constexpr u64 max_column_prefetch = 4;
    u64 poll_seconds = 12;
    u64 max_gap = 8192;
    // After authenticating an earlier post-block state, the new branch must
    // still exclude all slots known to be empty in the trusted checkpoint.
    u64 resume_after = 0;
    ColumnSelection column_indices = default_column_indices;
    static constexpr usize max_fallback_sources = 3;
    std::vector<std::string> fallback_sources;
    // Zero means fail immediately if an execution client is still syncing.
    static constexpr unsigned max_payload_retries = 6;
    unsigned payload_retries = 0;
    // Historical import can require a large database commit at fork choice.
    // Keep this deadline independent of payload retries and block production.
    static constexpr unsigned max_forkchoice_timeout_ms = 300000;
    std::optional<unsigned> forkchoice_timeout_ms;
    FinalityReader read_finality;
    fs::path column_dir;
    bool exclusive_output = false;
    bool check_anchor_bid() const { return !source.empty() || !column_dir.empty(); }
};
using FetchByRoot = std::function<Buffer(u64, const Root &)>;
using FetchEnvelope = FetchByRoot;
// A verifier passes fully checked batches to the optional synchronous archive
// sink. Batches cover consecutive slices of the configured column selection,
// in any order within each batch.
// The signed header is borrowed for this call only and present only for Fulu.
using ColumnSink = std::function<void(std::span<const DataColumnSidecar>)>;
using CheckColumns = std::function<void(const Spec &, const Root &, u64, std::span<const Pubkey>,
                                        const SignedBeaconBlockHeader *fulu, const ColumnSink &)>;
struct ForkchoiceUpdate {
    Root head, safe, finalized;
    u64 timestamp;
};
using NotifyForkchoice = std::function<void(const Spec &, const ForkchoiceUpdate &)>;
using Execution = std::function<void(const Spec &, const NewPayloadRequest &)>;
u64 read_slot(View data, usize offset);
BeaconState load_state(Spec &, View);
BeaconState load_state_file(Spec &, const fs::path &);
Root restore_post_block(Spec &, BeaconState &, const Root &trusted, const fs::path &, u64 max_gap);
void save_state(const fs::path &, const Spec &, const BeaconState &, bool exclusive = false);
Root latest_root(const Spec &, const BeaconState &, const Root &);
NewPayloadRequest verify_envelope(Step &, const SignedExecutionPayloadEnvelope &, const Root &);
class ArchiveStore;
// One staged terminal observation for the in-memory REST follower. An empty
// block is only meaningful when completing a previously published signed tip.
struct FollowTip {
    u64 slot = 0;
    Buffer block, envelope;
    std::vector<DataColumnSidecar> columns;
};
// Publish only after checking both target roots, the signed transition,
// payloads and any required columns. The callback owns its immutable bytes.
using PublishTip = std::function<void(FollowTip)>;
// A single branch, starting at a trusted state. Failed transitions invalidate
// this session. Persistence only occurs at successfully checked boundaries.
class Chain {
    friend void follow(Chain &, const Options &, const PublishTip &, bool);
    std::optional<FollowTip> collecting;
    Shared cache;
    const Options &opts;
    std::unique_ptr<ArchiveStore> archive;
    bool usable = true;
    // Only the HTTP follower may checkpoint a bid without its envelope.
    // A later child can require it, including after restarting from the SSZ.
    enum class Envelope { None, Pending, Deferred };
    Envelope envelope = Envelope::None;
    // Keep checkpoint candidates for one historical window. A checkpoint
    // from before our anchor may have an unknown execution ancestor.
    std::deque<std::pair<Root, Root>> checkpoints;
    Root execution_head{}, finalized_execution{}, last_finalized{};
    u64 execution_time = 0;
    // With ePBS a signed envelope may be available but a child may skip it.
    // Follow and checked column replay wait for a child's bid before promotion.
    std::optional<std::pair<Root, u64>> awaiting_child;
    bool pending_update = false;
    void remember_checkpoint();
    void check_parent_payload(const BeaconBlock *);
    void verify_columns(std::span<const Pubkey>, const SignedBeaconBlockHeader *fulu);
    void validate_execution(const NewPayloadRequest &);

  public:
    Step step;
    Root head, root;
    FetchEnvelope fetch;
    FetchByRoot fetch_columns;
    CheckColumns check_columns;
    Execution execute;
    NotifyForkchoice notify;
    usize blocks = 0, verified_envelopes = 0;
    Chain(const Spec &, BeaconState &, const Options &);
    ~Chain();
    bool needs_envelope() const { return envelope != Envelope::None; }
    void apply(View data, std::optional<u64> expected_slot = {});
    void finish();
    void persist();
};
// Validate the optional peer list before Engine setup or listener startup.
std::vector<std::string> checked_follow_sources(const Options &);
void follow(Chain &, const Options &, const PublishTip &publish = {}, bool pending_tip = false);
// Read-only preflight for an execution header from an authenticated checkpoint.
void check_engine_checkpoint(const Options &, const Spec &, const ExecutionPayloadHeader &);
Execution engine_client(const Options &, bool report = false, NotifyForkchoice *notify = nullptr);
} // namespace cl
