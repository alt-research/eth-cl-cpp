# Combine Engine blob data and peer columns

[recover_availability](../include/cl/availability.hpp) reconstructs the blobs and all 128 data column sidecars for one verified Gloas or later beacon block. It starts with the local [Engine blob pool](GET-BLOBS.md), then requests missing coverage from peers. A block without blob commitments returns an empty result without any lookup.

```cpp
// Use a block and message root authenticated by the same signed transition.
cl::BlobPool pool(engine_options);
cl::Kzg setup(".deps/c-kzg/src/trusted_setup.txt");
auto result = cl::recover_availability(spec, genesis_validators_root, block,
                                       verified_block_root, pool, peers, setup);
auto &blobs = result.recovered.blobs;      // Signed bid commitment order
auto &columns = result.recovered.columns; // Ascending column index
```

Supply a serial Engine session and up to 128 [column peers](../include/cl/column_sync.hpp) in preference order. The caller owns peer selection, transport, deadlines and cancellation. This API reconstructs data locally. It does not choose a head, attest, gossip, schedule custody, persist columns or prove that other nodes can retrieve the data.

## Partial results

A row represents one blob in the signed bid. Every row needs 64 distinct authenticated cell indices. Different rows can have different sets of available indices.

| Engine reply | Handling |
| --- | --- |
| [Osaka V2](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/osaka.md#engine_getblobsv2) | All blobs and their cell proofs, or a top-level null on any miss. |
| [Osaka V3](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/osaka.md#engine_getblobsv3) | Each null row retains its position in the commitment list. Keep valid rows and recover the missing ones. |
| [Amsterdam V4](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/amsterdam.md#engine_getblobsv4) | Query all 128 cell indices. Accept null rows or paired null cells and proofs. Verify every returned hit, including hits in incomplete columns. |

The optional final argument selects `BlobMethod::V2`, `V3` or `V4`. The default `Auto` uses the blob pool’s whole-blob preference, normally V3 when advertised. A top-level null marks `engine_unavailable`. An array of positional misses leaves that flag clear. If there are no verified local cells, reconstruction uses the existing `sync_columns` path. Engine transport errors, malformed objects and failed proofs propagate to the caller. The helper never downgrades a failed verification to a cache miss.

For partial coverage the planner favors advertised indices that help the most incomplete rows. It breaks ties in the peer’s advertised order. Each peer receives at most one request. A valid short reply updates coverage before selecting indices from the next peer. A stream rejected by `fetch_columns` with `Invalid` contributes no prefix, and the next peer may replace its data. Other transport exceptions propagate. Overlapping authenticated cells must agree.

Once every row has enough data, complete local blobs retain their checked cells and proofs. Remaining rows use [c-kzg recovery](RECOVER-COLUMNS.md) independently. The result must preserve all authenticated cells, match every original commitment and pass the [column builder's proof checks](BUILD-COLUMNS.md). Insufficient data raises an error. Missing data alone does not show that a block is invalid.

## Counters

`local_cells` counts individual verified Engine hits. `local_columns` counts only complete Engine columns, and `peer_columns` counts accepted full peer sidecars. `recovered.distinct` counts these complete input columns **before** row recovery. It can be zero when the rows have enough disjoint local cells. `requests`, `rejected` and `received_bytes` describe peer streams only. The byte count includes rejected frames counted by the underlying column client.

## Reproduce the checks

```sh
make -j3 test-availability AVAILABILITY_VECTORS=../eth-cl-refs/vectors/tests
```

The test replays two signed minimal-preset consensus-specs gossip fixtures and compares all reconstructed blob bytes and 128 columns with the original sample data, including the independently supplied column-zero SSZ. A disposable loopback Engine mock checks the versioned hash order and V4 bitmap. The peer exchanges use real SSZ-Snappy frames in memory. No running execution or beacon node is required.

- A one-blob Gloas case checks V2 and V3 local completion and both kinds of all-miss fallback. A V4 case combines 61 Engine cells with three peer columns after rejecting corrupted and interrupted replies.
- A 15-blob Izar case has a missing middle V3 row. Another case has 63 local V4 cells per row with no complete column. One peer column completes every row. With 64 disjoint local hits per row, zero peer requests are needed.
- Negative cases cover a wrong block root, insufficient cells, unpaired cell data, invalid KZG proofs, an Engine RPC error, an invalid V2 null row and reordered V3 blobs.

The lookup behavior follows the [Fulu local retrieval guidance](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#distributed-blob-publishing-using-blobs-retrieved-from-local-execution-layer-client), [Rattle’s V2 path](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/engine/src/blobs.rs) and [Lighthouse’s V4 positional checks](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/beacon_chain/src/fetch_blobs/mod.rs#L519-L579). The per-row request planner is a local implementation choice.
