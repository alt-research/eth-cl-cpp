# Resume after missed slots with a pending payload

A checkpoint may have advanced through empty slots while its latest execution bid still awaits a child. On the public Orb prefix, slots 131 and 132 were missed. Both checkpoints retain the beacon block at 130. Its payload envelope needs the state immediately after block 130 for signature, timestamp, bid and withdrawal checks.

Pass the advanced checkpoint as the ordinary state input and its independently trusted **state root** as `--state-root`. Supply the earlier post-block state using `--post-block-state`. The client checks the earlier state against the latest header in the trusted checkpoint. It then processes the missed slots again and requires the resulting state root to match the trusted root. Every new signed block must occur after the advanced checkpoint.

## Offline regression

Use the [cached Orb devnet 1 prefix](ORBIT.md). The test creates all states and archives in a temporary directory. Both peers are local. No execution client, wallet, live Beacon API or peer discovery is involved.

```sh
make -j4 build/beacon build/range-sync
python3 -B tests/orb_missed_anchor.py build --cache ../eth-cl-refs/orb-devnet-1
```

[The test](../tests/orb_missed_anchor.py) imports the captured signed blocks and envelopes from genesis through 135, then starts a separate C++ archive responder on a private Unix socket. It also serves the same branch from a loopback Beacon API with a fixed target at 135. It derives the slot 130 post-state and advances it independently to 131 and 132.

| Receiver | How it retrieves blocks |
| --- | --- |
| `range-sync` | Forward SSZ-snappy ranges from the verified archive |
| `range-sync --by-head` | Descending SSZ-snappy ancestry from the trusted block root |
| `beacon follow` | Numeric slots after the checkpoint, starting at 133 for the slot 132 state |
| `beacon follow --by-root` | Beacon API block roots from 135 back through 133 |

All eight successful restarts must authenticate the envelope for block 130. Block 133 selects that payload. Block 134 skips the bid of 133. Block 135 selects the payload of 134, and its own terminal envelope is verified. The saved range anchors at the verified post-state of 130 and contains exactly the signed blocks at 133, 134 and 135 and signed envelopes at 130, 134 and 135. The test compares the files byte for byte, checks the manifest ancestry and payload decisions, and verifies the final state against direct replay.

There are 24 rejection checks. All four modes must reject a missing or incorrect post-block state, a wrong trusted root, a changed checkpoint retaining the original header, and a synthetic checkpoint that skipped the real block at 133. Both HTTP modes also reject a missing or incorrectly signed envelope at 130. Each failure must preserve the existing checkpoint and leave no published range.

## Example using local endpoints

Given the two SSZ states, a loopback source and the Unix socket of a [verified archive peer](RANGE-CLI.md), the corresponding invocations are

```sh
config=../eth-cl-refs/orb-devnet-1/cl/config.yaml
trusted=0x74e2a9e9db4cf4735a5a8bd79f275033d9b4e3de9efcdb01ea8e44fc7a8ad018
build/beacon follow --config "$config" --state-root "$trusted" \
  --post-block-state 130.ssz --source "$LOCAL_BEACON" --by-root \
  --out follow-135.ssz 132.ssz

build/range-sync --config "$config" --state-root "$trusted" \
  --post-block-state 130.ssz --stream-socket "$LOCAL_SOCKET" --by-head \
  --target-slot 135 \
  --target-root 0xb892d42fd81e3d815c565f267b9e7fbaa661fb6d8f633c48124c36f9ea9e6a51 \
  --target-state-root 0x0e228d696fbbc538f40e902714ed64af0ebbc6e9f708e468dd5a785db8cd23f8 \
  --out range-135.ssz 132.ssz
```

The loopback Beacon API supplies the target for `follow`. The archive receiver requires both target roots explicitly. The uncompressed state at slot 135 has SHA-256 `63067c503877ad92c05531c8f46e5c461905b2a11a69f61cee5f5f2e851c07e0`. The saved range records the verified terminal envelope. A later child is still needed to establish whether that terminal payload was selected.
