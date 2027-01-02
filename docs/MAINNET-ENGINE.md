# Checking mainnet execution against a Beacon checkpoint

Use an independently trusted Fulu mainnet post-block state root. Obtain
finality evidence separately, for example with the
[signed execution target check](ENGINE-CHECKPOINT.md#derive-a-mainnet-execution-target).
`beacon execution-header` verifies the supplied state and extracts the header.
It does not establish finality on its own.

## Verified mainnet interval

The [GCP replay record](results/mainnet-15985728-witness.json) covers
execution heights 26,744,570 through 26,744,694. The signed finality
follower reached both endpoints, with 501 and 505 sync committee
participants. Its saved states matched independent Sigma Prime downloads.
The ending Beacon state authenticated 128 slot transitions, including
missed slots 15,985,662, 15,985,684 and 15,985,708.

| Measure | Result |
| --- | ---: |
| Beacon slots | 15,985,600 → 15,985,728 |
| Linked execution blocks | 125 |
| Transactions | 40,028 |
| Gas used | 3,798,040,608 |
| Cached input bytes | 1,981,031,209 |

The two eth-cpp builds at `9f0407b` used native execution and LEVM.
Both replayed each witness and matched every parent beacon root,
timestamp and execution hash. Their records matched the independent
eth-cpp replay driver's digest on the same files. The user RPC on the
existing eth-rattle node supplied the raw blocks and witnesses by hash.
No stateful Engine imported these blocks.

## Offline checks

The [witness helper](../tools/mainnet-witness.py) compares six execution
fields against the authenticated Beacon state. These are the number, hash,
parent hash, state root, receipts root and gas used. It accepts a saved
execution RPC block or a finalized `selection.anchor` from an eth-cpp report.
For example, with the checkpoint matching execution height 26,744,569, run

```sh
python3 -B tools/mainnet-witness.py build/beacon "$checkpoint" \
  --state-root "$trusted_root" --record "$el/docs/mainnet-rattle-26744569.json"
```

`record_matched` only compares commitments. To repeat execution, supply an
existing raw-block and witness JSON file. The helper also accepts this pair
without a saved report.

```sh
python3 -B tools/mainnet-witness.py build/beacon "$checkpoint" \
  --state-root "$trusted_root" --execution "$el/build/eth-cpp" \
  --witness "$cache/26744569.json"
```

The [EL replay reader](https://github.com/jiayaoqijia/eth-cpp/blob/eee754b0a5d6b3ec10eff2f95a9b38e47353379c/src/replay.cpp)
loads the RLP block and matching ancestry, code and state nodes. Its
[execution checks](https://github.com/jiayaoqijia/eth-cpp/blob/eee754b0a5d6b3ec10eff2f95a9b38e47353379c/src/execute.cpp#L469-L484)
verify gas, receipts and the resulting state root. The helper requires a
successful replay of exactly the committed block hash, number and gas before
setting `witness_replayed`. It records input digests and leaves
`engine_synced` false. No command here starts an Engine or needs credentials.
Run [the regression](../tests/mainnet_witness.py) with the same arguments
as the first example, optionally adding the execution pair.

The [EL report](https://github.com/jiayaoqijia/eth-cpp/blob/eee754b0a5d6b3ec10eff2f95a9b38e47353379c/docs/stateless.md#code-produced-during-a-transaction)
describes 357 linked mainnet witness checks across several builds, ending at
26,744,694. Those summaries cannot replace the original witnesses. The
separate stateless Engine methods take an RLP witness capped at 16 MiB,
return computed roots for the caller to compare and leave canonical state
unchanged. They need a compatible Engine listener.

## Replaying a mainnet range

`beacon execution-header --history-from START --state-root ROOT STATE`
includes one block root for each slot from START up to, but excluding,
the state's slot. The separate `block_root` field identifies the last
block. The command checks the full SSZ state root before returning any
header or historical entry.

Supply two independently pinned post-block states at most 8,192 slots apart
and a directory containing one `NUMBER.json` per execution block **after**
the start through the end, inclusive. Use the raw block and witness format of
[eth-cpp replay_rattle.py](https://github.com/jiayaoqijia/eth-cpp/blob/9f0407b422adc711d51c30a602f1983f0886f470/tools/replay_rattle.py).
For the interval from slot 15,985,600 to 15,985,728, the files run from
`26744570.json` through `26744694.json`. On the test VM, run

```sh
python3 -B tools/mainnet-witness-range.py build/beacon "$start_ssz" "$end_ssz" \
  --start-root "$start_root" --end-root "$end_root" --execution "$eth_cpp" \
  --cache "$cache" --jobs 2
```

The helper authenticates the start block against the end state's block-root
history. Each changed root requires one payload at exactly that slot's
mainnet timestamp with the preceding beacon root as its parent beacon root.
Repeated roots identify skipped slots. From the end execution hash, the
helper walks RLP parent hashes back to the start. For each cached file it
checks the height, transaction count and gas against a successful eth-cpp
replay of that exact block hash. No cache files are modified.

Run once per execution binary. Compare both endpoints, skipped slots,
counts, gas, input bytes and digests across runs, allowing the
`execution_sha256` to differ. The `history_sha256` digest covers concatenated
32-byte beacon block roots from start through end, including repeated roots.
`records_sha256` covers the descending JSON lines emitted in the EL driver's
format, including the SHA-256 of each exact witness file. Regenerated JSON
can change that digest even if execution results match. The
[range regression](../tests/mainnet_witness_range.py) takes the same
arguments and adds rejection cases and [reference totals](https://github.com/jiayaoqijia/eth-cpp/blob/eee754b0a5d6b3ec10eff2f95a9b38e47353379c/docs/mainnet-rattle-26744694.json).
Witness replay leaves `engine_synced` false and creates no persistent EL state.

### Resuming a bounded replay

By default the tool runs every block and writes no progress file. To split the
work, append `--progress "$work/native.json" --max-blocks 25` to the range
command. Use a new file in a private directory and a separate file per
execution binary. Save `progress_sha256` from the successful JSON output in
a trusted location separate from the file. To continue, repeat the command
with the same inputs and add `--resume-sha256 "$previous_pin"`. Omit
`--max-blocks` to finish all remaining blocks.

Each successful batch publishes one atomic snapshot and syncs the file and
directory. Keep the latest output pin. If the pin is lost or does not match,
start over with a fresh path. Computing a replacement pin from an untrusted
file would let that file assert that execution already happened.

Every resume verifies the Beacon states and history again, checks both
binary digests and rereads all previously checked files to rebuild the
exact pinned report before executing new blocks. The limit applies to new
executions. The regression splits at one block and checks that the resumed
run executes exactly the remainder. Partial reports count the verified
suffix ending at `last` and keep `witness_replayed` false until the chain
reaches the start. The progress file never sets `engine_synced`.

The [GCP restart record](results/mainnet-15985728-resume.json) covers
four separate invocations per eth-cpp backend. The first three executed
32, 47 and 46 new blocks in descending order. Both backends reached
10,639, 25,909 and 40,028 cumulative transactions with identical input
digests at every stop. Reopening the completed snapshot preserved its
digest. The finished reports matched the uninterrupted runs. The
regression also rejects a changed cache, a snapshot from a different
binary and a stale output pin.

### Comparing two completed runs

Use the final snapshots and their separately saved `progress_sha256` pins.
For example, the [restart record](results/mainnet-15985728-resume.json)
provides the pins for the native and LEVM snapshots.

```sh
python3 -B tools/mainnet-witness-range.py compare \
  "$work/native.json" "$native_pin" "$work/levm.json" "$levm_pin"
```

Either input may also be a saved JSON stdout report. In that case supply the
trusted SHA-256 of the exact stdout file, including the trailing newline.
The command checks both pins, requires complete slot and execution coverage
and compares every shared field, including both checkpoints, witness records,
history and totals. The execution binary digests must differ. Establish which
backends those binaries contain from their build records.

`reports_matched` records agreement between the pinned reports. Comparison
reads no witnesses, runs neither client and produces no resume pin or Engine
result. Run `tests/mainnet_witness_range.py compare` with the same four
arguments to exercise the format and tamper checks.

## What still prevents a stateful mainnet pair

At eth-cpp revision `47fe83e`, the
[writable chain configuration](https://github.com/alt-research/eth-cpp/blob/47fe83e1e48afcf91f23ed0063ce5a5ae3fa518a/src/database.cpp#L104-L111)
requires London and terminal difficulty at genesis. Mainnet reached both
later. [Archive sync](https://github.com/alt-research/eth-cpp/blob/47fe83e1e48afcf91f23ed0063ce5a5ae3fa518a/docs/mainnet-sync.md#L44-L51)
extends a checked tip by a bounded number of blocks and rejects safe and
finalized labels. Increasing the extension limit still requires the intervening
chain. [Archive serving](https://github.com/alt-research/eth-cpp/blob/47fe83e1e48afcf91f23ed0063ce5a5ae3fa518a/src/server.cpp#L1094-L1109)
omits the Engine listener.

The EL needs a writable mainnet path with validated parent state and durable
fork-choice labels. Once available, check the same canonical header and
state availability with [`beacon engine`](ENGINE-CHECKPOINT.md), require
`VALID` and the exact payload hash on subsequent imports, then reopen both
stores and check head, safe and finalized hashes before continuing.
