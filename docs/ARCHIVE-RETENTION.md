# Offline archive retention

`archive-retention` replays a dedicated [SSZ archive](ARCHIVE.md) and lists whole
ranges that precede a verified restart point. By default it only prints a plan.
An explicit export creates an independent copy of the retained ranges. Both
modes leave the entire source intact, so exporting requires additional space.

Use an immutable offline snapshot with all writers stopped. Archive writers
publish a completed range atomically, but they do not share an exclusion lock
with this tool. A second inventory checks names, sizes, timestamps and manifest hashes
after replay. That detects many changes but cannot exclude concurrent writers.
Do not automate moves from this report.

## Run

Supply the network configuration, the original state, a retained post-block
state at the end of an intermediate range and three independently trusted
roots. Keep both states outside the archive. The target root identifies the
last signed beacon block of the selected chain. A directory name or manifest
alone cannot establish trust.

```sh
make build/archive-retention
build/archive-retention --config "$config" --archive-dir "$archive" \
  --state-root "$initial_state_root" --retain-state-root "$retained_state_root" \
  --target-root "$terminal_block_root" "$initial_state" "$retained_state"
```

The program prints the selected head, finalized checkpoint, restart block and
earliest block to preserve. The tab-separated table lists each published range,
its signed block and envelope file counts, and the sum of file lengths including
the manifest. Byte totals describe logical data. Filesystem allocation and the
space a storage manager could recover may differ.

* `candidate` marks a whole range strictly before the preservation boundary.
* `retain` marks a range containing the boundary or any later range.

An empty candidate set is valid. A verification failure exits with status 1
without publishing a plan.

## Verify archived columns

Add `--require-columns .deps/c-kzg/src/trusted_setup.txt` to plan or export an
archive with `columns/` stores. The default selection is indices 0 through 63.
For a different selection, also pass `--column-indices "$indices"` with 64
distinct comma-separated indices in 0 through 127. The tool rejects column
stores without explicit opt-in.

When custody changes, repeat `--column-indices-from START_SLOT LIST` for each
change. The start slot must be the anchor of a later published range, which
is the previous range's last block slot. Supply canonical decimal slots in
strictly increasing order. Each selection applies to the entire range and
continues until the next change. Set the first range's selection with
`--column-indices`. The verifier takes these choices from the command line
and checks each list against the replayed branch.

For example, the Orb captures through slot 14,784 used indices 0 through 63.
The seven native ranges starting at that checkpoint used the same
[mixed selection](results/orb-15232-native.json). Given that independently
recorded list in `$native_indices`, run

```sh
build/archive-retention --config "$config" --archive-dir "$archive" \
  --state-root "$initial_state_root" --retain-state-root "$retained_state_root" \
  --target-root "$terminal_block_root" --require-columns "$setup" \
  --column-indices-from 14784 "$native_indices" "$initial_state" "$retained_state"
```

If both ranges stored a list for slot 14,784, the terminal copy must use
the old indices and the new anchor copy must use the new ones. Keep the
selection schedule separately when exporting. For a later replay of the
export alone, set the base selection for its first retained range and supply
only changes at subsequent anchors.

Each Fulu block with blob commitments requires a list bound to its replayed
signed header, commitments and inclusion proof. From Gloas onward, each
verified blob-bearing envelope requires a list matching its slot, beacon root
and bid commitments. This includes an envelope checked again at a range
boundary. Each list must contain exactly the selected indices in ascending
order and pass KZG verification for every cell. Empty stores, extra files,
missing lists and lists larger than 64 MiB fail verification.

The report adds `verified_columns` and `cell_proofs` for the entire input,
including repeated checks at range boundaries. File lengths include the SSZ
lists. Export rechecks the digest of each retained list against the bytes
verified during replay, then copies it unchanged.

The [paired Orb test](../tests/archive_retention.py) replayed four ranges
from 12,064 through 12,352 on GCP. It verified 17,472 sidecars and 128,896
cell proofs. With the restart state at 12,288 the export kept three ranges
including the one containing block 12,224. The test compared every retained
file with its source, checked independent storage and verified that the
source archive was unchanged.

## Export the retained archive

Repeat the same command with `--export-dir "$new_archive"` to copy exactly
the `retain` rows. Use a new path outside the source archive under an existing,
trusted parent. Even an empty directory or a dangling symlink is rejected.
Keep the pinned checkpoint and configuration separately. The export contains
only `ranges/`. To restart from the retained state, replay the ranges **after**
the checkpoint in order. Earlier exported ranges preserve signed witnesses.

The exporter stages independent files in a private sibling directory,
authenticates objects against replay, reads back each copy and replays the
staged suffix to the pinned head. It syncs files and directories before an
exclusive rename on Linux or macOS, then syncs the parent. A normal failure
before publication discards the stage. A crash may leave a hidden
`.retention-*` directory. If the final parent sync fails, the tool reports
failure and leaves the published copy in place with uncertain crash durability.
On success the report starts with `mode export`.

## Evidence and limits

1. The program orders every published range by its padded slot name and
   [replays the signed branch](../src/archive_req.cpp) from the trusted initial
   state. The verifier checks the manifest anchors, ancestry, transitions,
   signatures, state roots and terminal beacon root. Selected Gloas and later
   payloads need a verified signed envelope, including the tip. A later range
   can supply the previous range's missing anchor envelope.
2. The retained state must hash to its pin. Its latest header and post-state
   root must identify the signed block at that slot. The program reopens the
   suffix using that checkpoint and checks that replay reaches the same head.
   Both inputs must be at actual block slots or genesis.
3. Finality comes from the terminal post-state. The signed checkpoint block
   must be at or before the epoch boundary and its next block strictly after
   it. This accounts for missed slots. The retained block cannot be newer
   than this finalized block.
4. The planner also preserves the first non-genesis finalized block observed
   at or after restart. A new [Chain](../src/node.cpp) may need that older
   signed block to recover an execution label. If it predates the restart, it
   must still be within the state’s block-root history. This can keep more
   than one earlier range.

The archive directory must contain only `ranges/` and a single continuous
branch. The planner rejects staging directories, overlapping branches, unlisted
objects, symlinks inside the tree and shared files. The limits are 4,096
ranges, 131,072 slots after the initial state, 1 GiB per uncompressed
checkpoint and 1 MiB for configuration.
Normal replay gap and network payload limits still apply.

This check establishes consensus replay under the supplied trust pins. It
does not contact an Engine, infer execution validity from a manifest marker,
check network-wide data availability or evaluate a peer's history-serving
obligations. Column verification covers the selected cells only.
An archive range may also support other consumers and recovery points.
[In-memory fork-choice pruning](../src/fork_choice.cpp) is separate. This tool
does not persist votes, fork-choice state or a database recovery log.

## Regression tests

```sh
make test-archive-retention ARCHIVE_RETENTION_REFS=../eth-cl-refs
make test-archive-retention ARCHIVE_RETENTION_REFS=../eth-cl-refs \
  ARCHIVE_RETENTION_ORB=../eth-cl-refs/orb-devnet-1
python3 -B tests/archive_retention.py build --vectors "$vectors" \
  --setup .deps/c-kzg/src/trusted_setup.txt
python3 -B tests/archive_retention.py build --paired-states "$orb120" \
  --paired-archive "$orb120/paired138/archive" --config "$orb_config" \
  --setup .deps/c-kzg/src/trusted_setup.txt

# In Bash, supply the fourteen archive roots for the 46-range replay.
archives=()
for dir in "$orb120"/paired{138,148,182,210,258,267,293}/archive \
           "$native_root"/orbnative{338,345,367,395,427,455,474}/archive
do
  archives+=(--paired-archive "$dir")
done
python3 -B tests/archive_retention.py build --paired-states "$orb120" \
  --paired-through 15232 "${archives[@]}" --config "$orb_config" --setup "$setup"
```

The tests build disposable ranges from the signed 39-block Fulu/Gloas capture,
compare the terminal SSZ with the independent state and check the exact plan,
export contents and unchanged inputs. Fresh beacon processes replay the
exported ranges to byte-identical states. Cases include a recovered anchor
envelope, a pending tip, invalid pins, altered signatures, competing ranges,
path conflicts and interrupted writes. The optional Orb capture checks the
restart at slot 128, its slot-64 execution witness, missed slots and the
skipped bid at slot 133.

`--vectors` uses the pinned two-block minimal Fulu PeerDAS case. Valid lists
reach the finality check and publication remains blocked because that short
case has no signed finalized checkpoint. The paired Orb case uses
`seed/end.ssz` and `paired138/12288/end.ssz` under `--paired-states`. It copies
the first four [recorded ranges](results/orb-12064-paired.jsonl) to temporary
storage, checks proof counts through slot 12,352 and compares every exported
file with the source.

The longer case stages only the named ranges. It uses the two
`paired293/{14752,14784}/end.ssz` states to reject an unchanged selection,
a switch inside a range and a corrupted cell proof. It then replays from
12,064 with the recorded change at 14,784, verifies the expected totals
and checks every exported file. `--paired-retained FILE` can specify an
alternate location for the pinned restart state.

On GCP the 46 ranges through 15,232 required 185,280 sidecar checks
and 1,390,208 cell proofs. The slot 14,784 restart state required a
signed witness at 14,718. The export retained nine ranges spanning
both column selections. The test verified the exported bytes and
confirmed that the input was unchanged.
