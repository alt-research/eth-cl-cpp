# Replaying competing signed branches

`beacon-forks` reads a local event log in receipt order. It checks signed inputs, runs fork choice with an observation at the end of each recorded slot and [prunes finalized history](PRUNING.md). It starts no signer. The log supplies all event times and filenames. Use a local schedule you trust.

Build with `make -j6 build/beacon-forks`. The following one-slot example uses the [Orb sibling capture](ORB-SIBLINGS.md) including its signed anchor block.

```sh
cache=build/peer-siblings
printf '8096 0 envelope %s/envelopes/8096.ssz\n8096 2 observe\n' "$cache" >build/one-slot.events
build/beacon-forks --config "$cache/config.yaml" --events build/one-slot.events \
  --anchor-state-root 0x7bf974f6328f78847a7b68bfd7c380e38caad53207590af64d98e025b6713526 \
  --anchor-block "$cache/blocks/8096.ssz" \
  --target-block-root 0x7ccb8a582c791a457bcc58c7f88b2d06093e62b4f3ba287b808bb77e3a5db24e \
  --target-state-root 0x7bf974f6328f78847a7b68bfd7c380e38caad53207590af64d98e025b6713526 \
  --assume-available --assume-valid "$cache/check-8096.ssz"
```

A checkpoint is a trusted post-state at a nonzero epoch boundary with a block at that slot. The runner verifies the supplied block against the checkpoint header, execution payload or bid, state root and proposer signature. It treats the anchor as justified and finalized for this replay. Starting from genesis replaces the two anchor options with `--genesis-state-root ROOT`, supplies the genesis SSZ as the positional argument and starts at slot 1.

| Fork | Start | Execution inputs | Availability |
| --- | --- | --- | --- |
| Fulu | Genesis or checkpoint | Each block carries its payload. A signed checkpoint submits its own payload once. | Assumed |
| Gloas | Checkpoint | Start the log with the signed checkpoint envelope. | Assumed |
| Izar | Genesis or checkpoint | For a checkpoint, start the log with its signed envelope. | Assumed or checked from saved columns |

One run uses a single fork's schema. It rejects events beyond an upgrade and delayed objects from another fork. To test a boundary, use `beacon blocks` to apply the transition and start another store from the trusted boundary block and state. This resets fork-choice history.

## Event log

Each line has a decimal receipt slot, milliseconds into the slot, and an operation. Times must be nondecreasing. Every slot ends with exactly one `observe`, including missed slots. A block can arrive after its own slot. All other operations require one unquoted SSZ path, absolute or relative to the working directory. Paths cannot contain whitespace. The `.ssz_snappy` extension selects raw Snappy compression.

| Operation | Input |
| --- | --- |
| `block` | Signed beacon block whose parent is already known |
| `envelope` | Signed execution payload envelope for an imported block |
| `attestation` | Aggregate attestation received after its data slot |
| `payload_vote` | Signed payload attestation message for the receipt slot |
| `slashing` | Attester slashing |
| `observe` | No file. Record selected head, unsigned vote and execution labels |

The log accepts at most 8 MiB, 65,536 events, 4,096 bytes per line and 8,192 consecutive slots. Decoded event inputs and column responses share a 1 GiB budget. The initial state is limited to 128 MiB. The retained entry limit is the lesser of 256 and 2 GiB divided by the uncompressed initial state size. This estimate cannot bound process RSS. An observation that lacks a selected execution payload timestamp fails, including when the only available hash is from EL genesis.

## Trust and output

* Choose `--assume-available` to skip availability checks or supply `--require-columns SETUP --column-dir DIR` to verify saved sidecars before submitting each payload. The runner performs no network sampling.
* With `--assume-valid`, the runner checks execution block hashes and skips execution. To validate execution, replace that option with `--engine http://127.0.0.1:PORT --jwt FILE` for an isolated Engine with the required parent history. Add `--bogota-time SEC` to activate V6 payload submission at the specified Unix timestamp. The runner can send payloads before the final comparison. A failed replay can leave noncanonical payloads in the execution database. It sends a single fork-choice update only after matching both trusted terminal roots.
* Successful output is one JSON object per observation. The final row alone has `verified` set to true, indicating the trusted target matched. Every row names its execution and availability assumptions. The state commitment belongs to the selected block, even if the receipt slot is later. Same-slot votes have index zero. An older full head can receive index one.
* A full branch selects its payload. An empty branch selects its inherited payload. The `confirmed` field identifies the beacon block selected by [fast confirmation](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/fast-confirmation.md). In Gloas and Izar, the [safe execution hash](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/fork-choice.md) comes from the parent hash in that block's signed bid. The finalized execution hash comes from the bid at the finalized checkpoint. Fulu has no split payload branches. Its safe and finalized hashes identify the payloads in the respective blocks. Finalized is zero before post-genesis finality.

`ForkChoice::confirmed_execution_update()` requires a matching observation for the current slot, head and branch. It rejects a confirmed root outside the selected ancestry and unresolved execution dependencies. Callers without per-slot observations can still use `execution_update()` for conservative labels based on finality.

## Saved column format

For each delivered envelope whose signed bid contains blob commitments, save a single uncompressed Beacon API SSZ list as `DIR/0x<lowercase-beacon-block-root>.ssz`. Include exactly one sidecar per index from 0 through 63, in any order. Each response is limited to 64 MiB. A missing, repeated, misbound or invalid sidecar aborts replay. No file is needed for a skipped bid or an envelope with no blobs. In checked mode `availability` is `verified` and `verified_columns` counts verified sidecars across all delivered envelopes, including competing branches.

## Offline tests

The Fulu and Gloas fixture exercises genesis to slot 15, a restart at slot 8 and a new Gloas store at slot 16 through 39. The test checks 47 payload submissions across the three successful runs using a mock Engine. It also covers a missing envelope, a delayed block, invalid signatures, incorrect terminal commitments and rejected Engine responses.

```sh
make -j6 build/beacon-forks build/beacon
python3 -B tests/branch_devnet.py build/beacon-forks build/beacon ../eth-cl-refs/devnet
```

For Izar, use the public Orb prefix and sibling captures.

```sh
python3 -B tests/branch_replay.py build/beacon-forks --cache ../eth-cl-refs/orb-devnet-1 \
  --execution "$ETH_CPP"
python3 -B tests/branch_siblings.py build/beacon-forks --cache build/peer-siblings \
  --anchor-block build/peer-siblings/blocks/8096.ssz
```

The genesis test checks each observation through slot 192, including the missing bid envelope at 133. The paired test restarts a disposable eth-cpp database and checks all 176 canonical execution hashes, parents, state roots and gas usage. The last observation confirmed the beacon block at slot 190. Execution reached height 176 with safe height 173 and finalized height 117. The sibling test exercises both arrival orders for the two signed children of slot 8113.

For the [Orb 8384–8415 capture](ORBIT.md#checking-orb-columns-from-slot-8384-through-8415), reuse `config`, `state` and `fixture` from the capture instructions. Fetch the anchor block by root once. The test checks its SHA-256 digest before replay.

```sh
root=0x61c17f63b23d3acc5d0b284682315cf44ad38c9d9d6f3567f8b2227f32501956
curl -fsS -H 'Accept: application/octet-stream' -o build/anchor-8384.ssz \
  "https://beacon.orb-devnet-1.ethpandaops.io/eth/v2/beacon/blocks/$root"
python3 -B tests/branch_columns.py build/beacon-forks --config "$config" --state "$state" \
  --anchor-block build/anchor-8384.ssz --fixture "$fixture" --setup .deps/c-kzg/src/trusted_setup.txt
```

Append `--execution "$el" --genesis "$genesis" --seed build/orb-seed/chain.sqlite` to run against a temporary copy of the closed eth-cpp seed at height 7946. With an incorrect terminal proof the Engine received 29 payloads and no fork-choice update. The valid replay checked 1,792 sidecars for 217 blobs, submitted 30 payloads and sent one update. After restart the latest, safe and finalized heights were 7976, 7973 and 7946. This test anchors finality at slot 8384.
