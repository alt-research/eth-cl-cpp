# Replaying competing signed Izar branches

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

A checkpoint is a trusted post-state at a nonzero epoch boundary with a block at that slot. The runner verifies the supplied block against the checkpoint header, bid, state root and proposer signature. It treats the anchor as justified and finalized for this replay. Start with its signed envelope. An alternative launch from genesis replaces the two anchor options with `--genesis-state-root ROOT`, supplies the genesis SSZ as the positional argument and starts at slot 1.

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

The log accepts at most 8 MiB, 65,536 events, 4,096 bytes per line, 8,192 consecutive Izar slots and 1 GiB of decoded event inputs. The initial state is limited to 128 MiB. The retained entry limit is the lesser of 256 and 2 GiB divided by the uncompressed initial state size. This estimate cannot bound process RSS. An observation that lacks a selected execution payload timestamp fails, including when the only available hash is from EL genesis.

## Trust and output

* All runs require `--assume-available`. The runner has no sidecar acquisition or availability check.
* With `--assume-valid`, it checks execution block hashes and skips execution. To validate execution, replace that option with `--engine http://127.0.0.1:PORT --jwt FILE` for an isolated Engine with the required parent history. The runner can send payloads before the final comparison. A failed replay can leave noncanonical payloads in the execution database. It sends a single fork-choice update only after matching both trusted terminal roots.
* Successful output is one JSON object per observation. The final row alone has `verified` set to true, indicating the trusted target matched. Every row names its execution and availability assumptions. The state commitment belongs to the selected block, even if the receipt slot is later. Same-slot votes have index zero. An older full head can receive index one.
* On the execution side, a full branch selects its payload. An empty branch selects its inherited payload. Both safety labels use the execution parent of the finalized ePBS checkpoint. Epoch zero uses neutral safety labels. The fast-confirmation observation does not advance the Engine's safe hash.

## Offline tests

```sh
python3 -B tests/branch_replay.py build/beacon-forks --cache ../eth-cl-refs/orb-devnet-1 \
  --execution "$ETH_CPP"
python3 -B tests/branch_siblings.py build/beacon-forks --cache build/peer-siblings \
  --anchor-block build/peer-siblings/blocks/8096.ssz
```

The genesis test checks each observation through slot 192, including the missing bid envelope at 133. The paired test restarts a disposable eth-cpp database and checks all 176 canonical execution hashes, parents, state roots and gas usage. The terminal safe and finalized heights are both 117. The sibling test exercises both arrival orders for the two signed children of slot 8113.
