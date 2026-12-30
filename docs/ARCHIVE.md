# Verified SSZ archive

Add `--archive-dir DIR` to `beacon blocks`, `beacon follow` or the [range requester](RANGE-CLI.md) to retain signed blocks and verified signed execution payload envelopes. Use a dedicated local directory for each network and verification policy. Keep the checkpoint outside it. For example, with the 39-slot Gloas test capture, run

```sh
data=../eth-cl-refs/devnet
build/beacon blocks --config "$data/config.yaml" \
  --state-root 0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778 \
  --archive-dir build/gloas-archive --out build/gloas-39.ssz \
  --payload-dir "$data/envelopes" "$data/states/start.ssz" "$data"/blocks/*.ssz
```

Archival replay requires `--payload-dir` when a Gloas or later envelope must be checked. The follower fetches envelopes from the Beacon API. The usual `--state-root`, `--max-gap`, Engine and fork-choice checks still apply. Archiving alone enables no Engine calls.

## Published layout

Each successful nonempty advance publishes one directory under `DIR/ranges/`. Its name is `FIRST-LAST-ROOT`. FIRST and LAST are the first and last **block** slots in the range, each padded to 20 decimal digits. ROOT is the final beacon block root in lowercase, including its `0x` prefix.

* `blocks/00000000000000000016.ssz` illustrates the signed block filename. Lexical order is replay order. Missed slots have no record and no file.
* `envelopes/16.ssz` illustrates the unpadded signed envelope filename accepted by `--payload-dir`. The directory exists even for pre-Gloas ranges.
* `manifest.tsv` records the trusted anchor and every checked block. All files use uncompressed SSZ or plain text.
* `columns/16.ssz` is optional. With both `--require-columns KZG_SETUP` and `--archive-dir DIR`, the HTTP follower and range requester retain one SSZ list per newly verified blob-bearing Fulu block or selected Gloas or later envelope. This includes a pending anchor when the new range verifies its envelope. Empty bids and skipped envelopes have no list. If no list was written, there is no `columns/` directory.

The writer streams checked batches into the private staging directory. Each complete list holds the 64 selected indices in ascending order, independent of response order and request boundaries. HTTP follow and range sync both default to indices 0 through 63. Use [`--column-indices LIST`](COLUMN-SYNC.md#check-columns-during-follow) to select a different set. To serve the retained subset, pass `--archive-columns RANGE/columns --require-columns KZG_SETUP` to the [responder](COLUMN-RESPONDER.md). The responder checks the lists against the supplied branch and enforces its own size limits. Use a new archive directory if you change retrieval policy. Adding sidecars on a retry changes the file tree and conflicts with an already published range.

The first manifest line has six tab-separated fields in order. They are `# eth-cl-cpp-archive-v1`, anchor state slot, anchor block root, anchor state root, anchor envelope status and Engine mode. Mode `engine` means the configured Engine checked submitted payloads. Mode `unchecked` means only local checks ran. Neither mode implies a fork-choice update. The next line is the column header.

```text
slot	block_root	parent_root	state_root	envelope
```

Each subsequent row represents one verified block. Slots are unpadded decimal and roots are prefixed 32-byte hex. Parent links span missed slots. The envelope field has four possible values.

| Status | Meaning |
| --- | --- |
| `none` | No separate envelope was processed for this block or anchor in this range. |
| `verified` | The signed envelope passed local checks and any configured Engine checks. Its SSZ is present. A terminal envelope can still be skipped by a future child. |
| `skipped` | A checked child selected the earlier execution parent. |
| `pending` | The HTTP source returned 404 for a terminal bid. No decision about inclusion has been made. |

The follower can resume from the saved SSZ. If a child requires the previous terminal envelope, the new range stores that file under its **anchor slot** and records `verified` in the first line. A missing required envelope fails that advance. A verified child can also resolve an outstanding bid as `skipped`. Prior ranges stay immutable.

## Replay and integrity

Replay a complete range using its original trusted state. For the example above, with just one range, use

```sh
set -- build/gloas-archive/ranges/*
build/beacon blocks --config "$data/config.yaml" \
  --state-root 0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778 \
  --payload-dir "$1/envelopes" "$data/states/start.ssz" "$1"/blocks/*.ssz
```

For a pending terminal bid, include the resolving child and make any recovered envelope available in the replay payload directory. Verify anchor roots and parent links before joining ranges. Separate runs may overlap or contain different branches. A directory listing cannot establish canonicality, finality or data availability. The archive omits checkpoint states and branch selection data. The v1 manifest has no field for column verification. Recheck any retained sidecars before use.

Only consume completed directories in `ranges/`. Keep the archive writable only by trusted processes. Files are private at creation and ordinary retries compare the full tree byte for byte, refusing symlinks, extra entries or mismatches. The manifest has no signature. Before serving content from potentially modified storage, revalidate the signed SSZ against a trusted checkpoint and compare all roots. Never serve staging paths.

## Crash recovery

Writers stream SSZ and manifest rows into a private `.stage-*` directory, sync files and directories, complete any requested Engine fork-choice update, then publish by exclusive atomic directory rename. Linux and macOS filesystems must support no-replace rename and directory sync. The archive grows with retained history and has no automatic pruning.

A bad transition, wrong follow target or rejected Engine call leaves the prior checkpoint and published ranges intact. A killed writer may leave a private staging directory. Retrying uses a new directory. Remove stale staging directories only with all writers stopped.

Archive publication precedes checkpoint replacement. A crash or checkpoint write failure can leave a checked range ahead of the checkpoint. Replay from the last saved state with the same inputs. Identical ranges are reused. Changed metadata or contents under the same range name fail closed. Inspect the differing data or use a separate archive. The execution client, archive and checkpoint have separate persistence boundaries.

Run the offline regression suite with both cached captures using

```sh
python3 -B tests/archive_store.py build/beacon ../eth-cl-refs/devnet \
  --cache ../eth-cl-refs/orb-devnet-1
```

## Pinning a replay and resuming finality

With `blocks`, supply `--target-root HASH` to verify the final beacon block root before the fork-choice update, archive publication and checkpoint replacement. This check is separate from `--state-root`, which anchors the initial state. A failed replay may already have submitted individual payloads to the execution client.

On restart, reuse the same archive directory with `--update-forkchoice`. When a new finalized checkpoint predates the restart, the client looks for the corresponding block in published ranges. It checks the retained state history, walks back repeated roots for missed slots and recomputes the candidate's SSZ root. Only an exact match supplies an execution commitment. Starting with Gloas, that commitment is the payload bid's parent hash. Missing history cannot supply a new finalized label. The [Orb replay](ORBIT.md#paired-replay-across-the-validator-deposit) exercises this path.
