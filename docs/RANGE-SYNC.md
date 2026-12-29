# Checkpoint-to-checkpoint range sync

[cl::sync_range](../include/cl/range_sync.hpp) pulls signed beacon blocks and execution payload envelopes through the [req/resp codecs](REQRESP.md). A caller supplies a trusted starting state root and a later trusted block slot, block root and post-state root. Trust in those targets comes from outside the responding peer. This component follows one selected branch. Peer selection, discovery, stream negotiation and fork choice remain caller responsibilities.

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

Each exchange handles one request synchronously. There are no nested requests. A transport adapter would negotiate `cl::rpc::id(method)`, send the request, half-close the write side, frame incoming reads and call `receive` once per complete response chunk in order. Return only on clean EOF. Propagate every callback exception, reset or timeout. The adapter must bound its own reads, enforce deadlines and avoid retaining the supplied spans or callback. The current tests use in-process duplex exchanges with real SSZ-snappy bytes and no public transport.

## Verification and persistence

* Block requests use BeaconBlocksByRange v2 with step one. After a short nonempty response the next request resumes after its last block. Empty replies only advance the search cursor. A later verified block must still extend the previous checked head, and the target slot and both target roots must match.
* Set `RangeSyncOptions::by_head` or pass `range-sync --by-head` to choose BeaconBlocksByHead v1. Each descending request starts at a specific root. A partial reply continues at the oldest returned block’s parent. The peer can return additional ancestors before the checkpoint across missed slots. The client checks their wire links and stops staging when the trusted anchor is reached. It then reads the saved blocks forward, groups the required envelopes by root and performs the normal signed replay. The final block and state roots are mandatory in both modes.
* Gloas and later child bids identify which parent envelopes to request. ExecutionPayloadEnvelopesByRange v1 retrieves candidate envelopes. ExecutionPayloadEnvelopesByRoot v1 fills omitted items and requests the terminal envelope. After a partial by-root response, the client requests only the unresolved roots. A stream making no progress aborts the sync. A terminal bid with no available envelope needs a later target that resolves its status or a peer that has the envelope.
* The normal chain verifier independently checks bid selection, signed blocks, transitions, state roots, envelope signatures, payload contents and execution block hashes. A resumed post-block anchor can itself require an envelope. Only verified child selection can advance the execution head past an ePBS bid.
* Optional `execute` and `notify` callbacks connect an execution client. Both must throw on rejection. `notify` requires `execute`. Without these callbacks sync performs local consensus and payload checks only. The caller supplies transaction execution and data availability checks where required.
* The checked checkpoint and optional [archive](ARCHIVE.md) publish only after the entire target succeeds, including any requested execution fork-choice update. Failed streams, transitions or execution checks leave the prior checkpoint intact. An execution engine may have imported valid payloads before a later failure. Archive and checkpoint writes retain their separate crash boundaries.

## Limits and tests

The default window is 16 slots in range mode or 16 blocks in head mode, adjustable from 1 to 128 within protocol limits. Head mode limits its anonymous temporary file to 65,536 blocks and 4 GiB of SSZ. The default maximum gap is 8192 slots from the last checked block. Buffered uncompressed SSZ defaults to 64 MiB, configurable up to 256 MiB. An oversized window fails before publication. Reduce the slot count for larger payloads. Individual response frames are also bounded by the configured network payload size and framing overhead. `peak_buffered_bytes` counts queued SSZ only. It excludes the beacon state, transport storage, transient codec allocations and proposal verification work.

```sh
make -j4 build/range-sync-test
build/range-sync-test ../eth-cl-refs/devnet ../eth-cl-refs/orb-devnet-1
```

The first capture crosses the Gloas fork. The optional second capture exercises Orb through slot 192, missed slots 131 and 132, skipped bid 133 and a resumed anchor. Both test checkpoint bytes, the received archive, request counts and conservative execution-head selection. The suite injects invalid roots, signatures, framing, contexts, duplicate replies, missing data, transport resets, execution rejection and resource-limit failures.
