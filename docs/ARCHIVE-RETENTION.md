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
objects, symlinks inside the tree, shared files and ranges with optional
`columns/` stores. The limits are 4,096 ranges, 131,072 slots after the
initial state, 1 GiB per uncompressed checkpoint and 1 MiB for configuration.
Normal replay gap and network payload limits still apply.

This check establishes consensus replay under the supplied trust pins. It
does not contact an Engine, infer execution validity from a manifest marker,
verify data availability, or evaluate a peer's history-serving obligations.
An archive range may also support other consumers and recovery points.
[In-memory fork-choice pruning](../src/fork_choice.cpp) is separate. This tool
does not persist votes, fork-choice state or a database recovery log.

## Regression tests

```sh
make test-archive-retention ARCHIVE_RETENTION_REFS=../eth-cl-refs
make test-archive-retention ARCHIVE_RETENTION_REFS=../eth-cl-refs \
  ARCHIVE_RETENTION_ORB=../eth-cl-refs/orb-devnet-1
```

The tests build disposable ranges from the signed 39-block Fulu/Gloas capture,
compare the terminal SSZ with the independent state and check the exact plan,
export contents and unchanged inputs. Fresh beacon processes replay the
exported ranges to byte-identical states. Cases include a recovered anchor
envelope, a pending tip, invalid pins, altered signatures, competing ranges,
path conflicts and interrupted writes. The optional Orb capture checks the
restart at slot 128, its slot-64 execution witness, missed slots and the
skipped bid at slot 133.
