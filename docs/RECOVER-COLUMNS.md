# Recover blobs from authenticated data columns

[recover_columns](../include/cl/recover_columns.hpp) reconstructs the original blobs and all 128 full data column sidecars for one checked Gloas or later beacon block. It accepts unordered sidecars and requires at least **64 distinct columns** for a block with blobs. A block without commitments accepts only an empty input.

```cpp
// block and verified_root come from the same successful signed transition.
cl::Kzg setup(".deps/c-kzg/src/trusted_setup.txt");
auto recovered = cl::recover_columns(spec, block, verified_root, sidecars, setup);
// recovered.blobs follows the bid's commitment order.
// recovered.columns[i] is column index i.
```

## Trust boundary

The caller authenticates the signed block with a trusted state transition and supplies its verified block root. Gloas and Izar data column sidecars carry a block root and slot. They have no independent proposer signature. Recovery verifies the block message against that root and checks its fork, slot, bid, dimensions and ordered commitment list. A root copied from an untrusted sidecar cannot establish the block's authenticity.

The function rejects the entire operation on a mismatched block root or slot, an out-of-range index, a malformed column, legacy sidecar fields, conflicting duplicates or a failed proof. Identical copies count once. All distinct supplied columns must pass batched cell proof verification against the signed bid, even when a smaller subset would have sufficed.

For each blob row, the [c-kzg adapter](../src/kzg.cpp) passes sorted indices and authenticated cells to `recover_cells_and_kzg_proofs`. It assembles the original 131,072-byte blob from the first 64 returned cells, recomputes its KZG commitment and checks it against the bid. Recovery parallelizes independent rows using the configured worker pool. The [column builder](../src/build_columns.cpp) assembles and verifies the complete set of sidecars. Every supplied cell and proof must be unchanged.

This follows [Fulu recover_matrix](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/das-core.md#recover_matrix) and the [Gloas sidecar format](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/builder.md). The adapter uses the repository's pinned c-kzg library and trusted setup. This offline helper performs no sampling, peer selection, gossip or publication.

## Reproduce the checks

```sh
make -j3 test-recover-columns RECOVER_COLUMNS_VECTORS=../eth-cl-refs/vectors/tests
```

The test replays eight signed consensus-spec-tests v1.7.3 gossip blocks across Gloas and Izar, minimal and mainnet presets, and one-blob and 15-blob cases. The fixtures contain only column zero. The test regenerates the original public sample blobs using the consensus-specs seed, verifies their commitments against the signed block and leaves column zero out of each recovery subset.

The recovered bytes must match every original blob, each of the 128 expected columns and the independent column-zero SSZ fixture. Subsets include all 64 upper-half columns in reverse order, alternating columns and permuted sets of 65 and 127 columns. Separate checks exercise a complete matrix, insufficient distinct inputs, malformed indices, wrong cell and proof data, duplicate conflicts and same-slot columns valid for a different signed block.
