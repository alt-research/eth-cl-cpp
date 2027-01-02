# Replaying competing signed branches

To check multiple independent offline histories with one KZG initialization, use [batch replay](BRANCH-BATCH.md). Each command starts a fresh fork-choice store.

`beacon-forks` reads a local event log in receipt order. It checks signed inputs, runs fork choice with an observation at the end of each recorded slot and [prunes finalized history](PRUNING.md). It starts no signer. Use a local schedule you trust. Optional [mesh events](#receiving-blocks-from-a-peer) receive signed proposals, aggregates and execution payload envelopes over one authenticated connection.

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

A checkpoint is a trusted state at a nonzero epoch boundary. Normally the signed block and its post-state both belong to that slot. The runner verifies the supplied block against the checkpoint header, execution payload or bid, state root and proposer signature. It treats the anchor as justified and finalized for this replay. Starting from genesis replaces the two anchor options with `--genesis-state-root ROOT`, supplies the genesis SSZ as the positional argument and starts at slot 1.

| Fork | Start | Execution inputs | Availability |
| --- | --- | --- | --- |
| Deneb and Electra | Genesis or signed boundary block | Each block carries its payload. Use `observe_head` on Deneb. | Assumed or checked from [all blob sidecars](BRANCH-BLOB-GOSSIP.md) |
| Fulu | Genesis or checkpoint | Each block carries its payload. A signed checkpoint submits its own payload once. | Assumed or checked from saved columns |
| Gloas | Checkpoint | Start the log with the signed checkpoint envelope. | Assumed or checked from saved columns |
| Heze | Checkpoint | As for Gloas. The historical Hegota devnet 0 encoding requires explicit opt-in. | Assumed or checked from saved columns |
| Izar | Genesis or checkpoint | For a checkpoint, start the log with its signed envelope. | Assumed or checked from saved columns |

One run uses a single fork's schema. It rejects events beyond an upgrade and delayed objects from another fork. To test a boundary, use `beacon blocks` to apply the transition and start another store from the trusted boundary block and state. This resets fork-choice history.

## Missed epoch boundary

From Fulu onward, supply the advanced state as the positional argument and its trusted root with `--anchor-state-root`. The earlier signed block belongs in `--anchor-block` and its immediate post-state in `--post-block-state`. Both slots must use the same fork. The gap is limited to the smaller of 8,192 slots and the block root history.

The runner verifies the earlier block and its post-state, advances through every skipped slot and compares the resulting root to the trusted boundary. The clock, justification and finalization start at the boundary. The block keeps its own post-state for signatures, sidecar checks and the reported `state` and `head_slot`. Its first observation can therefore have a later `slot` than `head_slot`. A terminal target always identifies the selected block and its post-state.

Start the log at the boundary slot. On Gloas and later forks, supply the earlier signed envelope before the first observation. Fulu authenticates the embedded payload. Later block events must have a block slot strictly after the boundary. The devnet tests advance the signed Fulu slot 7 and Gloas slot 23 states past synthetic gaps. They also reject a restart across the Fulu to Gloas upgrade.

## Event log

Each line has a decimal receipt slot, milliseconds into the slot, and an operation. Times must be nondecreasing. Each slot ends with exactly one `observe` or `observe_head`, including missed slots. A saved block can arrive after its own slot. File inputs end with one unquoted path, absolute or relative to the working directory. Paths cannot contain whitespace. The `.ssz_snappy` extension selects raw Snappy compression for direct SSZ inputs. For gossip, the operation selects the file format regardless of extension.

| Operation | Input |
| --- | --- |
| `block` | Signed beacon block whose parent is already known |
| `envelope` | Signed execution payload envelope for an imported block |
| `attestation` | Aggregate attestation received after its data slot |
| `payload_vote` | Signed payload attestation message for the receipt slot |
| `slashing` | Attester slashing |
| `gossip` | Full topic name followed by a file containing one compressed SSZ message |
| `gossipsub` | Full topic name followed by a file containing one length-prefixed GossipSub v1.1 RPC with a single publication |
| `mesh_block` | No file or topic argument. Receive one signed block for this slot from the selected peer |
| `mesh_aggregate` | No file or topic argument. Receive one signed aggregate at this time from the selected peer |
| `mesh_envelope` | No file or topic argument. Receive one signed execution payload envelope from the selected peer on Gloas or later |
| `observe` | No file. Record selected head, unsigned vote and execution labels |
| `observe_head` | No file. Track the head and execution without preparing an unsigned vote |

An `observe_head` row omits `index`, `source_epoch`, `target_epoch` and `target_root`. Confirmation and pruning still run. Both terminal root checks apply unless you select `--observe-mesh`. Use `observe_head` for slots where the head is older than the state’s historical window and an `observe` would fail. Any voting observation still requires a recent head.

The log accepts at most 8 MiB, 65,536 events, 4,096 bytes per line and 8,192 consecutive slots. Decoded event inputs and saved sidecar responses share a 1 GiB budget. Each input state is limited to 512 MiB with a signed checkpoint anchor or a selected peer. File replay from genesis retains its 128 MiB limit. An observation that needs an execution payload timestamp fails if the only available hash is from EL genesis.

The default 2 GiB snapshot budget fits only six entries for a 326 MiB
mainnet anchor. For longer runs, set `--snapshot-budget-mib N` between
2,048 and 65,536. The client divides this budget by the larger input
state size, reserves one entry for a missed boundary if applicable and
caps the result at 256 entries. This estimate controls how many entries
the store may retain. Use a separate process memory limit to constrain RSS.

## Receiving blocks from a peer

Pair one to 32 mesh events with either `--peer-enr ENR` or `--peer-cache DIR --peer-id ID`. Schedule at most one receive per topic per slot, with one fork digest throughout. The command accepts one peer and disables peer access in batch mode. Supply a trusted start state. Each block's parent must be in fork choice before the event. The peer's Status establishes compatibility. Its advertised head supplies neither a trusted target nor a proof of finality.

For example, the [Fulu loopback fixture](../tests/libp2p_mesh.py) can receive the first two blocks from an authenticated local peer. Use the test network's genesis state and independently known roots for the slot-2 block and its post-state.

```sh
printf '1 0 mesh_block\n1 1000 observe_head\n2 0 mesh_block\n2 1000 observe_head\n' >build/mesh.events
build/beacon-forks --config "$data/config.yaml" --events build/mesh.events \
  --genesis-state-root "$GENESIS_STATE_ROOT" --peer-enr "$LOOPBACK_ENR" \
  --allow-loopback --peer-timeout-ms 12000 --consensus-only --assume-available \
  --target-block-root "$CHILD_ROOT" --target-state-root "$POST_STATE_ROOT" \
  "$data/states/start.ssz"
```

### Receipt time

`--allow-loopback` restricts the connection to loopback and uses the logged time for the fixture. Omit it for a public peer. Each public receive must begin in the requested slot or the preceding slot with the same fork and fork digest. The runner checks the wall clock again at receipt. That time must fall in the requested slot and cannot precede the start or the logged offset. It becomes the gossip and fork-choice receipt time. All subsequent events, including the observation, must be scheduled at or after it. A public mux frame completing two proposals fails the clock check because their scheduled slots differ.

### Exchange limits

The first mesh event opens the [native libp2p connection](LIBP2P.md). It negotiates `/meshsub/1.1.0` and subscribes to each scheduled topic in order of first use. The runner sends GRAFT for a topic only after the peer advertises it. Each event consumes the next anonymous publication in order. Local events can run between them. The connection closes after the last scheduled publication. The runner never relays messages.

For example, given a trusted parent in fork choice, these lines receive a late proposal and then a vote for it. The slot 2 observation sees the proposal before the vote takes effect. The slot 3 tick applies the queued vote. Both terminal roots are required whenever the schedule contains a `mesh_aggregate` or `mesh_envelope`.

```text
2 3000 mesh_block
2 3001 mesh_aggregate
2 3002 observe
3 0 observe
```

* `--peer-timeout-ms` accepts 1 through 300,000 ms and defaults to 15,000 ms for the entire exchange, including Status and work between receives. Allow time for the requested number of slots.
* All receives share 16 MiB of inbound stream data and at most 64 GossipSub RPCs, with one publication per publishing RPC. The receive loop processes up to 16,384 mux frames. Mplex also limits streaming data to 8,192 frames. The ordinary retained-state limits still apply.
* Each publication must match the next scheduled topic. Public messages retain the time the last fragment of their RPC arrived. Multiple publications completed in one read can share that timestamp. It must fall in the scheduled slot, at or after the event offset and the current fork-choice time. Loopback fixtures use the simulated event clock.
* The replay budget charges the larger of the raw Snappy payload and the declared SSZ size before decompression. Expansion is limited to 64 times the compressed size and the configured payload limit.

### Checking the selected head

Each signed block must pass gossip validation, match the requested slot and enter fork choice under the selected availability and execution policies. Schedule [envelopes](LIBP2P.md#receive-execution-payload-envelopes) after importing the corresponding block. Supply any required sidecars separately. A timeout, early close or rejected publication aborts the replay and withholds all rows, including earlier observations. The cumulative `mesh_blocks` and `mesh_envelopes` fields count accepted blocks and envelopes from the peer. The two target roots check the final selected head and its post-state.

For an observation without trusted terminal roots, replace both target arguments with `--observe-mesh`. Use only the block topic for mesh events. Keep `--consensus-only` and end the log with `mesh_block` immediately followed by `observe_head`. The trusted starting root, signature checks and selected availability policy still apply. Every row has `verified` set to false. This mode makes no Engine calls and supplies no verified checkpoint.

## Replaying gossip packets

A log can mix direct events and recorded gossip messages. These lines show the first slot of an Orb replay. Each file contains the raw Snappy payload of the gossip message.

```text
1 0 gossip /eth2/8f08b7c1/beacon_block/ssz_snappy block-1.snappy
1 1 gossip /eth2/8f08b7c1/execution_payload/ssz_snappy envelope-1.snappy
1 2 observe
```

For a capture from a negotiated `/meshsub/1.1.0` stream, supply the unsigned varint length prefix and protobuf body in each file.

```text
1 0 gossipsub /eth2/8f08b7c1/beacon_block/ssz_snappy block-1.rpc
1 1 gossipsub /eth2/8f08b7c1/execution_payload/ssz_snappy envelope-1.rpc
1 2 observe
```

Each event represents one arrival. The [codec](../src/gossipsub.cpp) requires exactly one anonymous publication whose topic matches the log. It rejects extra frames, trailing bytes, additional publications, subscriptions and control records. The publication must contain the topic and raw Snappy data fields exactly once. The `from`, `seqno`, `signature` and `key` fields are forbidden. Consensus signatures inside the SSZ data remain mandatory. This offline replay opens no peer connections and has no mesh or scoring state.

The runner checks the logged topic and fork digest for the receipt epoch, including blob schedule rotations, before contacting the Engine. When reading a file it enforces the [GossipSub size limits](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/phase0/p2p-interface.md#gossipsub-size-limits). It charges the larger of the complete file size and the declared SSZ size to the input budget before decompression. Both operations use the same [gossip validator](../src/gossip.cpp) at the recorded receipt time, share duplicate tracking and feed the same fork-choice store. A rejected or ignored packet aborts this strict replay, withholding observations and the terminal fork-choice update. Payloads that already reached the Engine can remain in its database.

The topics that can influence fork choice are `beacon_block`, `execution_payload`, `beacon_attestation_<subnet>`, `beacon_aggregate_and_proof`, `attester_slashing` and `payload_attestation_message`. Use the decimal subnet number without leading zeros. Deneb uses `Attestation` on individual attestation subnets. Electra and later forks use `SingleAttestation`. Izar disables aggregate gossip. For an earlier anchor at a missed boundary, use a direct `envelope` event because that packet predates the trusted checkpoint.

Six more topics update gossip tracking without affecting block weights or applying an operation to a state. Use `proposer_slashing` on all supported forks. Deneb through Heze also support `bls_to_execution_change`, `sync_committee_<subnet>` and `sync_committee_contribution_and_proof`. Gloas onward supports `proposer_preferences` and `execution_payload_bid`. With a genesis state these six message types can arrive in slot 0 before the first slot-1 event. There is no slot-0 observation. The same signature, subnet, timing and duplicate rules apply throughout the replay.

Before a bid, deliver the signed preference for that slot and dependent root. Supply the parent payload through `execution_payload` gossip so the validator can check the gas limit against the signed parent. A direct `envelope` event imports the payload without populating the gossip cache. Builder activation depends on the finality reached by the replay.

For Deneb or Electra `blob_sidecar_<subnet>` gossip, supply `--assume-available --kzg-setup FILE` or `--require-blobs SETUP --blob-dir DIR`. The [blob replay guide](BRANCH-BLOB-GOSSIP.md) covers packet timing and the complete sidecar list required for checked replay.

For `data_column_sidecar_<subnet>` gossip, supply `--assume-available --kzg-setup FILE` or `--require-columns SETUP --column-dir DIR`. Fulu checks the signed header and commitment proof. Gloas and later forks require the corresponding signed block in the store. Both blob and column packets update gossip tracking and can precede the first slot-1 event. They add no weight and give no availability credit. Checked replay still requires the saved sidecars for every blob-bearing payload.

The runner checks individual and aggregate attestations at receipt, including signatures, committee duties and the applicable subnet or aggregator proof. A future data slot fails replay even within the gossip clock tolerance. The [fork-choice timing rule](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/phase0/fork-choice.md#validate_on_attestation) delays the effect of a current-slot vote. At the next logged slot the runner advances the clock, applies queued votes in receipt order, then processes the first new event. Older eligible votes apply immediately. Direct `attestation` events still require a later receipt slot.

Fork choice checks the target branch and indexed signatures again when applying a vote. For a single vote it checks membership in the named committee at the target checkpoint and uses exactly the signed validator index. A queued vote whose branch was pruned fails replay. The queue accepts at most 4,096 messages and 16 MiB of signed values and variable fields per slot. The final observation leaves any same-slot votes unapplied. Replay ends there and saves no queue.

```sh
python3 -B tests/branch_gossip.py build/beacon-forks --cache ../eth-cl-refs/orb-devnet-1 \
  --execution "$ETH_CPP"
python3 -B tests/branch_payload_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests
python3 -B tests/branch_aggregate_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests
python3 -B tests/branch_slashing_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests
python3 -B tests/branch_operations_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests
python3 -B tests/branch_bids_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests
python3 -B tests/branch_blob_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests \
  --setup .deps/c-kzg/src/trusted_setup.txt --jobs 2
python3 -B tests/branch_column_gossip.py build/beacon-forks --vectors ../eth-cl-refs/vectors/tests \
  --setup .deps/c-kzg/src/trusted_setup.txt --jobs 2
```

The [Orb driver](../tests/branch_gossip.py) builds topic names, raw Snappy packets and length-prefixed RPCs independently from the saved signed inputs. It compares 192 observations from each format with direct replay of 177 blocks and 176 envelopes. The optional eth-cpp run uses raw gossip and checks every canonical execution header after restart. The Fulu and Gloas tests compare the exact calls to a mock Engine.

In a separate test the driver derives the first two slots' committees from Orb genesis and recovers 451 individual votes from signed blocks. It withholds block 3 to check whether those votes advance confirmation from genesis to block 1. Queuing all 451 votes or delivering the 223 slot-2 votes one slot late has the same effect as applying the slot-2 aggregate directly.

The [payload test](../tests/branch_payload_gossip.py) replays 95 occurrences of 17 distinct signed messages in 17 minimal Izar scenarios. All slot-1 prefixes pass. Seven two-slot runs match direct input. The other ten select an empty branch whose genesis execution timestamp is unknown, so the runner withholds the report.

The [aggregate test](../tests/branch_aggregate_gossip.py) checks 32 messages across 26 Fulu scenarios. In a separate two-branch replay the aggregate changes the selected block, post-state and execution hash at slot 3. The test compares raw and framed gossip with the unwrapped attestation, including a packet queued at slot 2 and a delayed packet.

The [slashing test](../tests/branch_slashing_gossip.py) checks 39 messages across 14 Fulu and 23 Izar scenarios. It moves the slot-zero packets to slot 1, the first receipt slot after genesis. In a separate Fulu replay an attestation changes the head. Evidence of equivocation removes that weight whether it arrives before or after the vote. Eight additional cases cover malformed index lists and overlapping evidence. The [Izar gossip rules](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/p2p-interface.md#attester_slashing) check for an unseen common index before rejecting unordered indices. The validator preserves the original order for signature checks.

The [operations test](../tests/branch_operations_gossip.py) checks 59 signed messages in 48 minimal Fulu and Izar scenarios. All 16 accepted packets leave the head trace unchanged. It verifies distinct diagnostics for 12 ignored and 31 rejected packets. Two sync committee scenarios include a signed block at slot 126 after a long gap. A signed sibling at slot 1 supplies the early execution commitment. The slot-1 head exceeds the 64-slot historical window at slot 66, so slots 66 through 125 use `observe_head`. Requesting a vote during that interval fails.

The [bid test](../tests/branch_bids_gossip.py) reproduces 25 of 25 preference verdicts and 24 of 49 bid verdicts from the minimal Izar cases. Two signed bids pass validation, including one followed by an ignored replacement. The remaining 25 scenarios set finality explicitly in the fixture. With the signed blocks alone the finalized epoch stays at zero, so replay stops at an inactive builder. These cases check that the replay preserves its own finality. Five later packets in those scenarios remain untested by this driver.

The [column test](../tests/branch_column_gossip.py) reproduces 26 Fulu and Izar verdicts, including three accepted, six ignored and seventeen rejected messages. Five separate controls cover artificial finality, a failed-block cache and a future block preloaded into the upstream store. Add `--orb-fixture build/public-8416 --orb-config build/orb-devnet-1/cl/config.yaml` to check that 64 authenticated packets cannot bypass a missing or invalid subset at the missed Orb boundary.

These tests cover all fourteen supported topics using saved packets. Only `mesh_block`, `mesh_aggregate` and `mesh_envelope` open a GossipSub connection.

## Trust and output

* Choose `--assume-available` to skip availability checks. To verify saved sidecars before submitting each payload, supply `--require-blobs SETUP --blob-dir DIR` for Deneb or Electra, or `--require-columns SETUP --column-dir DIR` from Fulu onward. The runner performs no network sampling.
* With `--assume-valid`, the runner checks execution block hashes and skips execution. To validate execution, replace that option with `--engine http://127.0.0.1:PORT --jwt FILE` for an isolated Engine with the required parent history. Add `--bogota-time SEC` to activate V6 payload submission at the specified Unix timestamp. The runner can send payloads before the final comparison. A failed replay can leave noncanonical payloads in the execution database. It sends a single fork-choice update only after matching both trusted terminal roots.
* Use `--consensus-only` for histories that omit the envelopes needed to derive execution timestamps. It checks the hashes of supplied payloads and enforces the selected availability policy. It never contacts an Engine. Rows have `execution_mode` set to `consensus_only` and omit `execution`, `safe` and `finalized`. Do not combine this option with `--assume-valid` or Engine options.
* Successful output is one JSON object per observation. With trusted terminal roots, the final row alone has `verified` set to true, indicating the trusted target matched. Every row names its execution and availability assumptions. The state commitment belongs to the selected block, even if the receipt slot is later. Same-slot votes have index zero. An older full head can receive index one.
* A full branch selects its payload. An empty branch selects its inherited payload. The `confirmed` field identifies the beacon block selected by [fast confirmation](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/fast-confirmation.md). From Gloas onward, the [safe execution hash](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/fork-choice.md) comes from the parent hash in that block's signed bid. The finalized execution hash comes from the bid at the finalized checkpoint. Deneb through Fulu have no split payload branches. Their safe and finalized hashes identify the payloads in the respective blocks. Finalized is zero before post-genesis finality.

`ForkChoice::confirmed_execution_update()` requires a matching observation for the current slot, head and branch. It rejects a confirmed root outside the selected ancestry and unresolved execution dependencies. Callers without per-slot observations can still use `execution_update()` for conservative labels based on finality.

## Saved column format

For each payload with blob commitments, save a single uncompressed Beacon API SSZ list as `DIR/0x<lowercase-beacon-block-root>.ssz`. Include exactly one sidecar per selected index in any order. Each response is limited to 64 MiB. A missing, repeated, misbound or invalid sidecar aborts replay before that payload reaches the Engine.

The default selection is 0 through 63. With `--require-columns`, pass
`--column-indices LIST` to replay any fixed set of 64 distinct indices
from 0 through 127. The comma-separated `custody_indices` from a
[native range run](RANGE-CLI.md#select-column-indices) works directly.
If the checkpoint came from a previous run with a different selection,
pass that run's list as `--anchor-column-indices LIST`. This override
applies only to the signed anchor root, including its envelope on Gloas
and later. Descendants still require the new selection.

On mainnet, a [64-block replay](results/mainnet-16001410-availability.json)
from 16,001,344 through 16,001,410 retained 65 states. The default
budget rejected this run without publishing observations. At 24,576 MiB,
the client checked 3,712 columns and matched the head and state at all
67 observations, including two missed slots.

The [next checkpoint test](results/mainnet-16001504-availability.json)
started at 16,001,472 with indices 0 through 63 on the signed anchor.
The following 32 blocks used the [new peer selection](results/mainnet-16001666-native.txt)
with indices up to 71. Applying that selection to the old anchor failed.
With the correct override the client verified 1,792 columns and matched
all 33 observations through [finalized slot 16,001,504](results/mainnet-16001504-finalized.json).
Both runs checked the saved
columns and used `--consensus-only`. They performed no Engine execution.

The [shared validator page build](results/mainnet-16001696-availability.json)
replayed another 64 blocks starting at 16,001,632. The anchor and
descendants used different nondefault column selections. Omitting the
anchor override failed. With the two correct selections the client checked
3,712 columns and reproduced all 65 head and state observations through
[finalized slot 16,001,696](results/mainnet-16001696-finalized.json).
This run verified availability and excluded execution.

The [validator index build](results/mainnet-16001889-availability.json)
started at 16,001,824 and imported 64 blocks through
[finalized slot 16,001,889](results/mainnet-16001889-finalized.json).
It reproduced 66 head and state observations, including the anchor and
the missed slot at 16,001,888. Using the descendants' selection on the
anchor failed. With the correct selections the client verified 3,840
columns. Execution was disabled.

* [Fulu](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/fulu/fork-choice.md#modified-is_data_available) checks each signed block, including a signed checkpoint. Its sidecars must carry the same header and proposer signature as that block, the ordered commitments from its body and a valid commitments branch to the body root. At a missed boundary, use the earlier block's root and slot.
* [Gloas and later](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/fork-choice.md#modified-is_data_available) check each delivered signed envelope against the corresponding block's bid. Its sidecars must carry that block's slot and root. An undelivered bid requires no file.

Both paths verify the selected KZG proofs. Blob-free payloads require no file. In checked mode `availability` is `verified` and `verified_columns` counts verified sidecars across all supplied payloads, including competing branches. This records local verification of the saved subset only.

## Offline tests

The [cross-fork column test](../tests/branch_fork_columns.py) checks two signed Fulu PeerDAS blocks and restarts at a simulated missed boundary. It tests signed Gloas and Heze checkpoints with a blob-free envelope and separately with an undelivered 15-blob bid. It rejects a missing file and unrelated cells and proofs for a real six-blob Gloas envelope. The devnet capture lacks matching columns for that envelope.

```sh
python3 -B tests/branch_fork_columns.py build --vectors ../eth-cl-refs/vectors/tests \
    --devnet ../eth-cl-refs/devnet --setup .deps/c-kzg/src/trusted_setup.txt
```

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

### Heze on Hegota devnet 0

Both `beacon` and `beacon-forks` accept `--hegota-devnet-0` for the older registration schema on the network with Heze version `0x90389525` at epoch 20. The branch runner requires a Heze checkpoint with this option. Omit it for the standard Heze schema.

The [test](../tests/branch_hegota.py) uses the saved devnet 0 capture with `config.yaml`, `start.ssz` at slot 60064, `expected.ssz` at slot 61088, 972 signed blocks and 969 signed envelopes. It reconstructs the missed boundary at 60096 and checks 33 observations through 60128. A second run starts a fresh store at 60128. Its short form ends at 60371, after the first unfulfilled bid.

```sh
python3 -B tests/branch_hegota.py build/beacon-forks build/beacon ../eth-cl-refs/hegota --full
```

The full second run checks 961 observations through 61088, including the skipped bids at 60369, 60401 and 61027. The store pruned 850 entries, retained up to 96 and finished with 63. The test checks state history, signed votes, execution labels and the final checkpoint. Exact confirmation positions use a recorded output digest for regression detection. This capture assumes execution validity and availability.

### Public Orb gap at slot 8416

The finalized block at 8417 extends 8415 directly. The public slot 8447 state independently records the repeated block root at 8416 and the new state root after the epoch transition. The [test](../tests/branch_missed.py) reconstructs the 8416 state from 8415, checks all four historical commitments and compares the two replay starts through 8418. A control changes an older history entry and pins the altered state's own root. The replay rejects it because the signed post-state cannot reproduce it.

Use the saved public `state-8415.ssz` and `state-8447.ssz` checkpoints in a capture directory named by `missed`. Preserve the [header](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/8417) responses as `header-SLOT.json` for 8415 through 8418, including the JSON 404 at 8416. For slots 8415, 8417 and 8418, save the uncompressed block, envelope and data columns 0 through 63 by beacon block root as `blocks/SLOT.ssz`, `envelopes/SLOT.ssz` and `columns/SLOT.ssz`. The test pins input digests, validates the headers and checks the column contents after ordering by index. A historical node may have pruned these inputs.

```sh
python3 -B tests/branch_missed.py build/beacon-forks build/beacon \
  --config "$config" --fixture "$missed" --setup .deps/c-kzg/src/trusted_setup.txt
```

The standalone test assumes valid execution. Append `--missed-fixture "$missed" --beacon build/beacon` to the paired 8384 command to extend the same disposable eth-cpp database. This restart verified 192 sidecars for 27 blobs, submitted the known payload at 8415 and the new payloads at 8417 and 8418, then issued one Bogota fork-choice update. After another restart, the canonical hashes and parents at heights 7976 through 7978 matched the envelopes. The latest, safe and finalized heights were 7978, 7975 and 7975. The trusted checkpoint sets this replay's finality floor.
