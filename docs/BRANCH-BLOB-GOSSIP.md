# Deneb and Electra blob replay

[`beacon-forks`](BRANCH-REPLAY.md) can validate an individual saved gossip packet or require the complete blob sidecar list for each signed block. Both modes use the pinned c-kzg setup. The runner reads local files and does no network sampling.

## Replay one signed sidecar

The following minimal Deneb test vector supplies a signed header, the first blob and its proofs. Its parent is genesis. The signed child block itself has yet to arrive, so the observation still selects genesis.

```sh
make -j2 build/beacon-forks
vectors=../eth-cl-refs/vectors/tests
d="$vectors/minimal/deneb/networking/gossip_blob_sidecar/pyspec_tests/gossip_blob_sidecar__valid"
printf '1 500 gossip /eth2/0cbce901/blob_sidecar_0/ssz_snappy %s\n1 501 observe_head\n' \
  "$d"/blob_sidecar_*.ssz_snappy >build/deneb.events
state=0x3e5036522426995ac27df7f2dff816ee63ccfda94ce717211e9a9346dd33c0fc
build/beacon-forks --config "$d/config.yaml" --events build/deneb.events \
  --genesis-state-root "$state" --target-state-root "$state" \
  --target-block-root 0xc7b49846b77458c9bb38cd1a9a79218db57bd0a20127c0a875b528af35e83568 \
  --assume-available --kzg-setup .deps/c-kzg/src/trusted_setup.txt \
  --consensus-only "$d/state.ssz_snappy"
```

Use one raw Snappy block containing SSZ `BlobSidecar` per event. The receipt time is the slot plus the offset in milliseconds. Packets can precede the first block, including during the allowed clock disparity in slot zero. The receipt epoch fixes the fork digest. The topic carries the decimal subnet number without leading zeros.

The validator applies the [Deneb](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/deneb/p2p-interface.md#new-blob_sidecar_subnet_id) or [Electra](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/electra/p2p-interface.md#modified-blob_sidecar_subnet_id) limits. It checks the parent and finalized ancestry, proposer signature and duty, commitment branch to the signed body root and blob KZG proof. An accepted packet records the slot, proposer and blob index. A duplicate, a future or finalized slot, or an unseen parent results in `gossip ignored`. Ignored and rejected packets both stop replay and withhold all reports.

Deneb requires `observe_head` because its attestation data needs a committee index. Electra also supports `observe`. Both forks can start from genesis or an epoch boundary with the signed block and its own trusted post-state. Restart across a missed boundary starts with Fulu.

## Verify every blob before execution

Replace `--assume-available --kzg-setup FILE` with `--require-blobs FILE --blob-dir DIR`. For each nonempty commitment list save `DIR/0x<lowercase-beacon-block-root>.ssz` as the uncompressed SSZ list of blob sidecars. Standard sidecars are 131,928 bytes each. Concatenate them without a count prefix or offset table. Use the unsigned beacon block's root for the filename.

* Supply exactly one sidecar for each commitment position, in any order. Equal commitments at different indices still require distinct positions and inclusion branches.
* Every sidecar must carry the same header and proposer signature as the authenticated block. Its commitment must match the indexed entry, its inclusion branch must reach the signed body root and its KZG proof must validate the blob.
* The gate includes the signed checkpoint and competing blocks. Zero commitments require no file. A missing or invalid list stops replay before that block reaches an Engine. The same gate applies with `--assume-valid` or `--consensus-only`.
* Each response is limited to 64 MiB. Sidecar files and event payloads share the replay's 1 GiB input budget.

Checked observations report `availability` as `verified` and a cumulative `verified_blobs` count. These fields describe local input coverage only. Gossip packets never contribute to this count or substitute for a saved list. In assumed mode the report retains `availability` set to `assumed` even if every individual packet passed.

## Reproduce the checks

The driver uses [offline batches](BRANCH-BATCH.md) by default. Add `--single` to launch a fresh process per replay. Both modes check competing signed children in each fork. A sibling with the same slot, proposer and parent still needs its own authenticated sidecar. The replacement test rejects a list copied from the other child and accepts the list with the correct signed header.

```sh
make -j2 build/beacon-forks build/branches
vectors=../eth-cl-refs/vectors/tests
python3 -B tests/branch_blob_gossip.py build/beacon-forks --vectors "$vectors" \
  --setup .deps/c-kzg/src/trusted_setup.txt --jobs 2
build/branches "$vectors" minimal/deneb/networking/gossip_blob_sidecar \
  minimal/electra/networking/gossip_blob_sidecar \
  minimal/deneb/fork_choice/on_block/pyspec_tests/simple_blob_data \
  minimal/electra/fork_choice/on_block/pyspec_tests/simple_blob_data
```

The [CLI driver](../tests/branch_blob_gossip.py) checks the fixture digests, sidecar roots, fork digests and Merkle branches independently. Of 36 pinned minimal networking scenarios, 30 reproduce the upstream final verdict directly. Four accept, six ignore and twenty reject. The other six supply an artificial finality checkpoint or a failed-block cache. The CLI tests those packets with only the signed history available. The native harness supplies the upstream store overrides and checks all 36 original verdicts.

The driver also uses each fork's `fork_choice/on_block/pyspec_tests/simple_blob_data` signed two-block history, `sanity/blocks/pyspec_tests/one_blob_max_txs` and `sanity/blocks/pyspec_tests/empty_epoch_transition`. It constructs sidecars from the public blobs, proofs, signed blocks and independently computed branches. The maximum transaction cases repeat a genuine commitment six or nine times. They test all subnets, reversed list order, duplicate indices and short lists. The signed slot-8 checkpoints have no commitments and exercise the finalized-slot cutoff. These tests run offline without Engine execution.
