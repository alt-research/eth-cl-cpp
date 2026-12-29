# Gloas and Izar data column production

`include/cl/build_columns.hpp` provides two in-memory builders for the
[Gloas sidecar format](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/builder.md#modified-get_data_column_sidecars).
Both require a previously checked beacon block and its independently verified
**message root**. Use the root from the verified block transition. The builders
check this association, the active fork, SSZ encoding, slot, bid parent,
network blob limit and KZG dimensions. The caller remains responsible for
block signature and transition checks, execution validation and publication
policy.

## From an execution build

Keep the complete [local Engine build](BUILD-PAYLOAD.md) until the matching
beacon block is checked. The exported self-build bid and payload request alone
lack the blobs and cell proofs.

```cpp
auto columns = cl::build_columns(spec, signed_block.message, verified_block_root,
                                 built_payload, kzg);
```

The function verifies that the local self-build bid commits to the payload's
execution hash, parent, RANDAO, gas limit, execution requests and ordered
commitments. It accepts the two [unpaid bid recipient conventions](SELF-BUILD.md).
Each commitment must agree with its versioned hash and with the original
131,072-byte blob. The builder recomputes cells with `Kzg::extend_blob(blob,
false)` and uses the Engine's proofs in blob order. It checks each column
against the signed bid using `Kzg::column`.

## From complete rows

`cl::columns_from_cells(spec, block, verified_block_root, rows, kzg)` takes one
`Kzg::Extension` per blob in the block's commitment order. It supports complete
rows from either a proposer or an external builder. Every row must contain
128 cells of 2,048 bytes and 128 matching proofs. The function checks each
commitment and verifies the proof batch for every produced column.

Both APIs return an empty vector for zero blobs. Otherwise they return 128
`DataColumnSidecar` objects in ascending index order. Each carries its slot,
block root, and one cell and proof per blob. The earlier Fulu header and
inclusion fields stay absent. Row extension and column verification use the
client's bounded worker pool. A failed check throws before returning any
sidecars. Neither function selects a head, signs a message or contacts peers.

## Reproduce the checks

Run the following with the cached consensus-specs v1.7.3 test release,
the pinned Ethereum setup and a disposable copy of a Bogota-capable
`eth-cpp` binary.

```sh
make -j4 build/build-columns-test build/build-blob-test
python3 -B tests/build_columns.py build/build-columns-test \
  --vectors ../eth-cl-refs/vectors/tests --threads 4
python3 -B tests/build_blob.py build/build-blob-test build/eth-cpp-orb-local \
  --fixture ../eth-c++/tests/blob.json --setup .deps/c-kzg/src/trusted_setup.txt
```

The first suite loads eight signed gossip vectors across the minimal and
mainnet presets, Gloas and Izar, with either one or fifteen blobs. The fixtures
omit the blob bytes, so the test recreates them from the
[public sample generator](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/tests/core/pyspec/eth_consensus_specs/test/helpers/blob.py#L58).
It verifies the block transitions, compares column zero byte for byte with
each supplied sidecar, and verifies and SSZ-round-trips all 1,024 columns.
Negative cases include mismatched roots, row order, dimensions, cell sizes,
proofs, fork and active blob limits.

The second suite uses a real one-blob candidate from the disposable execution
client on chain 31337. Its matching beacon block is a synthetic unsigned
fixture. It checks all 128 sidecars, reconstructs the blob from the first 64
cells, and rejects eight altered local inputs in addition to five malformed
Engine replies. No live validator or public node participates.
