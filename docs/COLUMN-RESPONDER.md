# Checked data column responses

[ColumnResponder](../include/cl/column_responder.hpp) serves full Fulu and later data column sidecars from a bounded in-memory subset of one verified branch. It uses [Req/Resp](REQRESP.md) framing for `DataColumnSidecarsByRoot` and `DataColumnSidecarsByRange`. The caller supplies the transport and selects the branch.

```cpp
cl::ColumnResponder store(network, genesis_validators_root);
store.add(block, verified_block_root, local_columns, setup);
store.respond(protocol, request_bytes, [&](cl::View chunk) {
    // Consume or copy this one complete response chunk before returning.
    send_chunk(chunk);
});
```

## Admission and storage

The caller first authenticates the signed beacon block by running its transition and provides that block's independently checked message root. On Fulu, pass the full signed block to `store.add_fulu(signed_block, verified_block_root, local_columns, setup)`. The responder compares every signed header to the replayed block, checks its commitment inclusion branch and verifies the ordered commitments and KZG proofs. A trusted Fulu checkpoint alone cannot authenticate the proposer's signature, so the responder serves only blocks replayed after it.

From Gloas onward, the block overload checks canonical encoding, fork and bid commitments. A second overload accepts a trusted immediate post-block `BeaconState` and its verified block root. This allows a responder to serve the anchor's columns even when the signed block itself predates the archive. The state must match the network, fork, latest header and bid at that slot. A state advanced across missed slots cannot stand in for the immediate post-block state.

Both Gloas overloads associate each sidecar with the exact block root and slot, check dimensions and verify the cell proofs against the ordered bid commitments. The Gloas and later format has no separate sidecar signature.

New blocks must extend the last stored root at a strictly higher slot. Missed slots are allowed. Add an intermediate block with an empty column span to retain branch continuity. Later additions can fill in custody for any stored block. Use a separate responder when selecting another branch.

An admission either succeeds as a whole or changes nothing. The responder owns canonical SSZ bytes, so discarding or editing the original sidecars cannot change later replies. An identical duplicate is counted once. A conflicting duplicate, invalid proof, wrong branch or exceeded capacity rejects the entire batch. Verification runs outside the admission lock.

| Constructor limit | Default | What it bounds |
| --- | ---: | --- |
| `max_columns` | 1,024 | Distinct stored block-root and column-index pairs |
| `max_bytes` | 64 MiB | Sum of stored sidecars' uncompressed SSZ lengths |
| `max_blocks` | 1,024 | Branch entries, including blocks with no local columns |

`size()` reports the column count and `bytes()` the SSZ total. Index metadata, allocator overhead and transient proof workspaces are separate. Capacity exhaustion leaves the previous contents intact. There is no automatic eviction.

## Loading an archive

The [range CLI](RANGE-CLI.md#require-data-columns) pairs `--archive-columns DIR` with `--require-columns SETUP` for local ranges and `--serve-fd`. Its [ArchiveColumns](../include/cl/archive_columns.hpp) adapter checks the trusted starting state and each verified block post-state during replay. Only a successfully replayed branch with the selected head becomes available to requesters. The adapter retains checked bytes in memory. Replacing a source file after startup cannot change a reply.

For each slot visited, the loader looks up `DIR/SLOT.ssz` directly. Use an unpadded decimal slot, for example `DIR/7813.ssz`, and a regular file containing one uncompressed Beacon API SSZ list of 1–128 sidecars. A saved range's `columns` directory can be used directly. The directory and slot files cannot be symlinks. A missing slot file leaves that block without columns. A present file requires a replayed Fulu block or a verified Gloas or later block with blob commitments.

The loader rejects repeated indices, including byte-identical duplicates, before admission. It checks the encoded file length before allocation. Each list entry contributes a four-byte offset plus the [encoded sidecar size](RANGE-SYNC.md#limits-and-tests) for its fork. The file limit is 64 MiB. The archive adapter separately caps its in-memory store at **64 MiB** of encoded sidecars by default. [`--archive-column-bytes`](RANGE-CLI.md#require-data-columns) sets this budget up to 512 MiB. The cap excludes list offsets. The limits of 65,536 distinct columns and 65,536 block entries still apply. The latter includes eligible blocks with no file so that later additions still have to extend the same branch. These bounds are independent of the [requester's buffer budget](RANGE-SYNC.md#limits-and-tests).

## Replies

The responder first parses and bounds the entire request. Range responses contain all available requested columns in increasing slot and column-index order, skipping missing slots. By-root responses follow the requested identifier and index order. Each block and index pair is returned at most once. Unknown or uncustodied columns are omitted. An empty result ends cleanly with no response chunks.

Fulu serves each replayed block with locally held columns, including the terminal block. From Gloas onward the archive applies the [Prysm Gloas range policy](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/sync/rpc_data_column_sidecars_by_range.go#L186-L210). A checked child determines whether its parent payload was selected, even when the parent is the initial checkpoint. A by-range request omits skipped payloads. At the branch tip the archive must have verified the envelope before it returns columns by range. By-root requests can still retrieve a known sidecar in either case. The standalone store has no child or envelope policy unless the caller supplies a range filter.

The response selects a fixed set of matching buffers before calling the sender. Concurrent additions and additions from the callback become visible to the next request. The sender receives one SSZ-Snappy frame with the appropriate fork digest at a time. A callback error propagates to the caller, which must abort that stream.

The CLI negotiates both [Fulu column request formats](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#datacolumnsidecarsbyrange-v1) only when an archive column source is configured. The local responder makes no custody assignment or retention guarantee. Metadata still advertises zero custody groups. A live peer would need a policy for unavailable history and independent branch selection. See [column recovery](RECOVER-COLUMNS.md) for reconstructing missing data.

## Offline checks

The [Fulu responder test](../tests/serve_fulu_columns.py) loads four sidecars for slot 1 and all 128 for slot 2 from the signed minimal PeerDAS fixture. It checks response order, contexts, missing custody and the terminal block with and without light client collection.

```sh
make -j6 build/beacon build/range-sync
python3 -B tests/serve_fulu_columns.py build --vectors ../eth-cl-refs/vectors/tests
```

```sh
make -j3 test-column-responder COLUMN_RESPONDER_VECTORS=../eth-cl-refs/vectors/tests
```

The test verifies eight signed Gloas and Izar gossip blocks, covering both minimal and mainnet presets with one and 15 blobs. It takes column zero from each official fixture and regenerates three more from the original public sample data. A separate response reader decodes every returned frame. Tests exercise partial custody, backfill during streaming, bad proofs, duplicate and malformed requests, wrong fork digests, admission limits, storage ownership and interrupted callbacks. Additional synthetic branch metadata tests isolate missed slots, ancestry and multi-block ordering.

The [range column test](../tests/range_columns.py) independently checks the by-range response for indices 0, 63 and 127 at Orb slots 7813 and 7814. It also exercises by-root queries, malformed responses and a damaged source proof. See the [offline runner](ORB-TESTS.md) for capture requirements and the optional loopback bridge.

The [selection test](../tests/range_column_selection.py) uses Orb slot 8033, whose signed bid skipped the seven-blob payload at 8032. It checks the same by-root and by-range queries with a verified terminal envelope and then with a simulated pending head. The old responder sent both slots by range. The corrected responder sends only 8033 in the first case and no columns in the second. Both queries by root succeed in both cases.

```sh
python3 -B tests/range_column_selection.py --config ../eth-cl-refs/orb-devnet-1/cl/config.yaml \
  --fixture build/columns-8033 --state STATE_8032.ssz --download
```

Supply the saved slot-8032 checkpoint. The public API declined the historical state request with HTTP 403. The download requires a fresh directory and access to the historical block, envelope and sidecars. Omit `--state` and `--download` for an offline run. The test pins the checkpoint, signed child, envelope and both column-zero lists by SHA-256.
