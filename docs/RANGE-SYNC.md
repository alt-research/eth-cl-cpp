# Checkpoint-to-checkpoint range sync

[cl::sync_range](../include/cl/range_sync.hpp) pulls signed beacon blocks, execution payload envelopes and optional data column sidecars through the [req/resp codecs](REQRESP.md). A caller supplies a trusted starting state root and a later trusted block slot, block root and post-state root. Trust in those targets comes from outside the responding peer. This component follows one selected branch. Peer selection, discovery, stream negotiation and fork choice remain caller responsibilities.

For a [signed finality target](RANGE-CLI.md#select-a-target-using-signed-finality),
pass `RangeTarget{}`, set an independent clock and select either
`RangeSyncOptions::peer_finality`, `split_finality` or a trusted `read_finality` verifier.
Use `finality_reader` to verify a Beacon API proof. The result then contains
the verified header, signature slot and participation count. A stale proof,
wrong clock, conflicting Status or incomplete stream cannot publish a target.
With [`attested_head`](RANGE-CLI.md#replay-a-signed-candidate-head) enabled,
the peer proof selects a later candidate for replay. The result exposes
the candidate through `attested` and retains the proven checkpoint in
`finality`. The candidate must agree with the proven finality in both
the post-state checkpoint and the block root history. Only a fresh path
can receive the candidate SSZ. All checkpoint writes sync the parent
directory after publication. A directory sync error is reported even
though the new file may already be visible.

`RangeSyncOptions::finalized_output` also requires `output` and
`attested_head`. Like [Lighthouse's state cache](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/store/src/state_cache.rs#L127-L180),
the requester keeps a separate finalized state. Here the restart file
tracks the exact block named by the proof. A missed epoch boundary can
put that block before the boundary. The requester stages the SSZ on disk
before mutating the state again, so it can continue with one in-memory
state. Each file is published exclusively after verification. The two
publications are separate filesystem operations.

For sequential candidate replays, pass the prior attested slot in
`previous_attested_slot` and reload the proven finalized state with
its trusted root. A repeated finalized slot or a non-advancing candidate
stops the continuation before the first block request. The optional
`signers` cache is reusable even when the new candidate follows a
different branch. The client checks each key against the new state.

In `peer_finality` mode a clean multistream refusal of the optional proof
method can move selection to another Status candidate before sending any
request for the proof. In `split_finality` mode, `proof_peers` defaults
to one. Raising the count reserves the first N providers for proofs.
A failed Status, a clean protocol refusal or a recognized disconnect
before the first proof response byte can advance to another proof
provider. Data peers cannot supply the proof in this mode. The CLI can
also [rotate unavailable proof pools](RANGE-CLI.md#rotate-unavailable-proof-services).

## Connect a request stream

The local [archive responder](ARCHIVE-REQ.md) implements the peer side of the exchange. With an already opened responder, a caller can run

```cpp
cl::RangeExchange exchange = [&](cl::rpc::Protocol method, cl::View request,
                                 const std::function<void(cl::View)> &receive) {
    responder.respond(method, request, receive);
};
auto start = cl::load_state(spec, cl::read_file(checkpoint));
cl::RangeSyncOptions options;
options.output = "verified.ssz";
options.archive_dir = "received";
auto result = cl::sync_range(spec, std::move(start), trusted_state_root,
                             {target_slot, target_block_root, target_state_root},
                             exchange, options);
```

Each exchange handles one request synchronously. There are no nested requests. A transport adapter negotiates `cl::rpc::id(method)`, sends the request, half-closes the write side, frames incoming reads and calls `receive` once per complete response chunk in order. Return only on clean EOF. Propagate every callback exception, reset or timeout. The adapter must bound its own reads, enforce deadlines and avoid retaining the supplied spans or callback. The [range CLI](RANGE-CLI.md) supports Unix streams and [native libp2p](LIBP2P.md) over TCP.

## Verification and persistence

* Block requests use BeaconBlocksByRange v2 with step one. After a short nonempty response the next request resumes after its last block. Empty replies advance the search cursor. With a signed target from `peer_finality` or `read_finality`, an empty first interval containing the target or an explicit `RangeDisconnected` before the first response byte can instead [move retrieval to another Status peer](RANGE-CLI.md#select-a-target-using-signed-finality). The verified proof and both Status claims remain binding. `selected_peer` identifies the block provider. `finality_peer` records the proof provider only for a peer-supplied proof. A later verified block must still extend the previous checked head, and the target slot and both target roots must match.
* Set `RangeSyncOptions::by_head` or pass `range-sync --by-head` to choose BeaconBlocksByHead v1. Each descending request starts at a specific root. A partial reply continues at the oldest returned block’s parent. The peer can return additional ancestors before the checkpoint across missed slots. The client checks their wire links and stops staging when the trusted anchor is reached. It then reads the saved blocks forward, groups the required envelopes by root and performs the normal signed replay. The final block and state roots are mandatory in both modes.
* Gloas and later child bids identify which parent envelopes to request. ExecutionPayloadEnvelopesByRange v1 retrieves candidate envelopes. ExecutionPayloadEnvelopesByRoot v1 fills omitted items and requests the terminal envelope. After a partial by-root response, the client requests only the unresolved roots. A stream making no progress aborts the sync. A terminal bid with no available envelope needs a later target that resolves its status or a peer that has the envelope.
* The normal chain verifier independently checks bid selection, signed blocks, transitions, state roots, envelope signatures, payload contents and execution block hashes. A resumed post-block anchor can itself require an envelope. Only verified child selection can advance the execution head past an ePBS bid.
* Optional `execute` and `notify` callbacks connect an execution client. Both must throw on rejection. `notify` requires `execute`. Without these callbacks the client still verifies consensus and payload commitments. It skips transaction execution. Column verification is a separate option.
* The checked checkpoint and optional [archive](ARCHIVE.md) publish only after the entire target succeeds, including any requested execution fork-choice update. Failed streams, transitions or execution checks leave the prior checkpoint intact. An execution engine may have imported valid payloads before a later failure. Archive and checkpoint writes retain their separate crash boundaries.

## Column verification

The default fetches columns by root. On forward Fulu sync,
`RangeSyncOptions::column_range_slots` enables [batched retrieval](RANGE-CLI.md#fetch-fulu-columns-by-range).
The client uses only the slot and blob count of future blocks to budget
the response. It decodes within the remaining byte limit, then checks the
exact index set, header including the proposer signature, commitments,
inclusion branch and KZG proofs against each replayed block. It cannot
publish a prefix if a later block or sidecar fails.

For by-root retrieval, `RangeSyncOptions::retry_columns` can replace
a sole custodian on `RangeDisconnected` before the first response byte.
The new provider must cover the initial history and the fixed custody
selection. An interrupted response after the first chunk still fails.
The [handoff tests](../tests/range_sync.cpp) check the next block uses
the replacement and that disabling retries leaves the failure visible.

Set `RangeSyncOptions::retry_ranges` to preflight [replacement peers](RANGE-CLI.md#retry-a-fulu-range-on-another-peer).
With `defer_reserves` the client negotiates a replacement only on failure.
With signed custody masks it accepts up to 63 alternatives in this mode.
Both primary and reserve providers must advertise history covering the
first requested slot before they can contribute to custody coverage.
After exhausting individual replacements it combines surviving sessions
with untouched data peers. It excludes the failed provider, reuses the
other peers' accepted Status only if they cover the original history
floor, and requests fresh rows from every member of the replacement group.
Until all 64 indices are covered, the group receives no data requests.
The optional `rejected_peer` callback reports each failed Status or staged
range exchange before advancing to another candidate.
The client stages the full block response and retries a failed exchange
or a disconnected first parent. A replacement rechecks any empty pages
since the last verified block or restored checkpoint. A conflicting
terminal root still ends the run. For a failed column window it releases
all rows before allocating the replacement window. Each reserve gets one
connection attempt. A complete response that fails binding
to the signed block or fails KZG verification ends the run.

Set `RangeSyncOptions::require_columns` to a pointer to a [cl::Kzg](../include/cl/kzg.hpp) instance loaded with the trusted setup. Keep it alive for the entire synchronous call. The default null pointer disables column retrieval. The effective starting checkpoint must be Fulu or later on a 128-column network. For an in-process exchange, route `cl::rpc::Protocol::ColumnsByRoot` to a [ColumnResponder or ArchiveColumns](COLUMN-RESPONDER.md) on the same verified branch. The block responder alone cannot answer this method.

On Fulu, the client requests the selected indices using `DataColumnSidecarsByRoot` v1 after verifying each new signed block with blob commitments and before submitting its payload to the Engine. The sidecars must carry that exact proposer signature, header and ordered commitments. The client verifies each commitment inclusion branch.

From Gloas onward, the request runs after checking a signed envelope and before submitting its payload to the Engine. The commitment list comes from the authenticated bid. A required envelope at the anchor follows the same path as a later envelope, including the terminal one. An empty commitment list or a bid skipped by the child produces no column requests.

The client accepts any response order within a request. It requires each requested index exactly once across the accepted responses, with the correct fork context, block root, slot, cell count and proof count. It verifies the KZG cell proofs against the ordered commitments. By default, a malformed, incomplete or invalid batch aborts the sync before publication.

To complete a batch from multiple providers, append up to seven `RangeExchange` callbacks to `RangeSyncOptions::column_peers`. They can only receive `ColumnsByRoot` requests. The primary exchange supplies Status. Separate provider lists handle blocks and envelopes. For each batch the requester first asks the primary and then tries the additional providers in order, once each, until every index is covered. It requests only the indices still missing from that batch. The [CLI](RANGE-CLI.md#additional-column-peers) accepts a separate Unix socket for each provider.

An exchange that reaches clean EOF can supply any subset of its request, including an empty response. An exchange that throws `cl::Invalid`, returns a peer error or fails any protocol or KZG check contributes **no** columns. The next provider can replace its entire response. Earlier valid responses remain usable. Other exceptions propagate. Only a complete batch reaches the archive writer. If the providers run out first, the advance fails before submitting that envelope to the Engine, updating fork choice or publishing the checkpoint.

Set `RangeSyncOptions::column_indices` to 64 strictly increasing, distinct indices from 0 through 127 or use [`--column-indices LIST`](RANGE-CLI.md) on the command line. The default is indices 0–63. The requester requires that exact set across all providers. A complete local response cannot establish availability across the network. See [column recovery](RECOVER-COLUMNS.md) for the separate reconstruction API.

When `archive_dir` is set, each verified batch streams to the [staged archive](ARCHIVE.md). The published range holds one canonical SSZ list of 64 sidecars per checked slot at `columns/SLOT.ssz`, sorted by index even if replies arrived out of order. The anchor file is present when the sync required columns for its envelope. The requester can write a list without keeping all 64 columns in memory.

## Limits and tests

The default window is 16 slots in range mode or 16 blocks in head mode, adjustable from 1 to 128 within protocol limits. Head mode limits its anonymous temporary file to 65,536 blocks and 4 GiB of SSZ. The default maximum gap is 8192 slots from the last checked block. Buffered uncompressed SSZ defaults to 64 MiB, configurable up to 256 MiB. Individual response frames are also bounded by the configured network payload size and framing overhead.

With `n` commitments, one uncompressed Fulu sidecar occupies `356 + 2144 * n` bytes including a signed header, four branch nodes and the commitments. A Gloas or later sidecar occupies `56 + 2096 * n` bytes. Each cell uses 2,048 bytes and its KZG proof uses 48. The client subtracts the current window's block and envelope bytes from `max_buffered_bytes`, then requests as many remaining indices as fit. It verifies and releases each batch before the next request. If the window exceeds the budget or leaves less than one sidecar of space, the sync fails. Reduce `slots_per_request` or raise the byte limit.

`RangeSyncResult::requests` counts req/resp exchanges. `column_requests` counts either column RPCs (included in exchanges) or separate HTTP GETs (excluded from exchanges). For by-root retrieval, `column_fallbacks` counts requests to additional providers and `rejected_column_responses` excludes valid short or empty replies. For by-range retrieval, each discarded window followed by a retry increments both counters. `verified_columns` counts accepted sidecars across the entire replay. `peak_buffered_bytes` includes the queued block and envelope SSZ and the largest concurrent sidecar batch, including retained partial results. It excludes beacon state, responder storage, transport buffers, temporary codec allocations and proof workspaces.

```sh
make -j4 build/range-sync-test
build/range-sync-test ../eth-cl-refs/devnet ../eth-cl-refs/orb-devnet-1
```

The first capture crosses the Gloas fork. The optional second capture exercises Orb through slot 192, missed slots 131 and 132, skipped bid 133 and a resumed anchor. Both test checkpoint bytes, the received archive, request counts and conservative execution-head selection. The suite injects invalid roots, signatures, framing, contexts, duplicate replies, missing data, transport resets, execution rejection and resource-limit failures.

The [Orb column integration test](RANGE-CLI.md#check-columns-on-the-orb-capture) exercises both sync directions, split requests, reordered sidecars, insufficient buffer space and damaged or missing data. It checks that failures preserve the prior checkpoint and leave no published range or temporary staging directory.

On the 7813–7814 capture, eight batches completed in 24 column requests when a second peer sent empty replies and a third filled the missing indices. Two damaged primary responses in a separate run were discarded and replaced. The tests also check that seven unused fallback peers receive no calls when the primary is complete. The [paired eth-cpp replay](ORBIT.md#checking-orb-columns-from-slot-8384-through-8415) checks the Engine and checkpoint when even the last peer cannot fill a gap.
