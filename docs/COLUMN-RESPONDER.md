# Checked data column responses

[ColumnResponder](../include/cl/column_responder.hpp) serves full Gloas and later data column sidecars from a bounded in-memory subset of one verified branch. It uses [Req/Resp](REQRESP.md) framing for `DataColumnSidecarsByRoot` and `DataColumnSidecarsByRange`. The caller supplies the transport and selects the branch.

```cpp
cl::ColumnResponder store(network, genesis_validators_root);
store.add(block, verified_block_root, local_columns, setup);
store.respond(protocol, request_bytes, [&](cl::View chunk) {
    // Consume or copy this one complete response chunk before returning.
    send_chunk(chunk);
});
```

## Admission and storage

The caller first authenticates the signed beacon block by running its transition and provides that block's independently checked message root. Each addition verifies the block's canonical encoding, fork and bid commitments, associates every sidecar with the exact block root and slot and verifies its cell proofs against the ordered commitments. The post-Gloas format has no separate sidecar signature.

New blocks must extend the last stored root at a strictly higher slot. Missed slots are allowed. Add an intermediate block with an empty column span to retain branch continuity. Later additions can fill in custody for any stored block. Use a separate responder when selecting another branch.

An admission either succeeds as a whole or changes nothing. The responder owns canonical SSZ bytes, so discarding or editing the original sidecars cannot change later replies. An identical duplicate is counted once. A conflicting duplicate, invalid proof, wrong branch or exceeded capacity rejects the entire batch. Verification runs outside the admission lock.

| Constructor limit | Default | What it bounds |
| --- | ---: | --- |
| `max_columns` | 1,024 | Distinct stored block-root and column-index pairs |
| `max_bytes` | 64 MiB | Sum of stored sidecars' uncompressed SSZ lengths |
| `max_blocks` | 1,024 | Branch entries, including blocks with no local columns |

`size()` reports the column count and `bytes()` the SSZ total. Index metadata, allocator overhead and transient proof workspaces are separate. Capacity exhaustion leaves the previous contents intact. There is no automatic eviction.

## Replies

The responder first parses and bounds the entire request. Range responses contain all available requested columns in increasing slot and column-index order, skipping missing slots. By-root responses follow the requested identifier and index order. Each block and index pair is returned at most once. Unknown or uncustodied columns are omitted. An empty result ends cleanly with no response chunks.

The response selects a fixed set of matching buffers before calling the sender. Concurrent additions and additions from the callback become visible to the next request. The sender receives one SSZ-Snappy frame with the appropriate fork digest at a time. A callback error propagates to the caller, which must abort that stream.

This component implements the [Fulu column request formats](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#datacolumnsidecarsbyrange-v1) with Gloas block association. A live peer still needs transport negotiation, fork choice, custody assignment, historical retention and a policy for returning `ResourceUnavailable` when it cannot serve the required history. See [column recovery](RECOVER-COLUMNS.md) for reconstructing missing data.

## Offline checks

```sh
make -j3 test-column-responder COLUMN_RESPONDER_VECTORS=../eth-cl-refs/vectors/tests
```

The test verifies eight signed Gloas and Izar gossip blocks, covering both minimal and mainnet presets with one and 15 blobs. It takes column zero from each official fixture and regenerates three more from the original public sample data. A separate response reader decodes every returned frame. Tests exercise partial custody, backfill during streaming, bad proofs, duplicate and malformed requests, wrong fork digests, admission limits, storage ownership and interrupted callbacks. Additional synthetic branch metadata tests isolate missed slots, ancestry and multi-block ordering.
