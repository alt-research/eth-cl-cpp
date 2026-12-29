# Build an unsigned Izar proposal offline

`izar-proposal build` takes a trusted Izar post-block checkpoint, a target slot and separate SSZ inputs. It runs the [proposal assembler](IZAR-PROPOSAL.md) and writes an unsigned `BeaconBlock`. It reports the proposer index, parent root, block root, post-state root, signing root and vote selection counts. This executable has no wallet, signer, Engine or network client.

## Reproduce an archived proposal

The example uses the [pinned Orb devnet capture](ORBIT.md). Both output paths must be new.

```sh
make -j3 build/izar-proposal
cache=../eth-cl-refs/orb-devnet-1
cfg="$cache/cl/config.yaml"
state="$cache/cl/genesis.ssz"
root=0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8
work=$(mktemp -d)
parts="$work/parts"

build/izar-proposal extract "$cfg" "$state" "$root" "$cache/blocks/1.ssz" "$parts"

build/izar-proposal build "$cfg" "$state" "$root" 1 \
  --bid "$parts/bid.ssz" --vrf "$parts/vrf.ssz" --graffiti "$parts/graffiti.ssz" \
  --proposer-slashings "$parts/proposer-slashings.ssz" \
  --attester-slashings "$parts/attester-slashings.ssz" \
  --singles "$parts/singles.ssz" --input-priority --out "$work/unsigned.ssz"
```

`extract` is optional. It verifies the full signed beacon block transition, including the proposer signature and state root. It uses committee assignments to convert each group back to signed votes. Only the six component files above are exported. The build command computes the post-state and signing roots independently. It receives no proposed header or proposer signature.

## Supply local components

Use a trusted network configuration and the independently verified 32-byte state root with the `0x` prefix. The requested decimal slot must be after the checkpoint, within 8,192 slots. All component files use Izar SSZ.

| Argument | Input |
| --- | --- |
| `--bid` | Required `SignedExecutionPayloadBid`. A self-build can use the SSZ file produced by `build-payload --bid-out`. |
| `--vrf` | Required proposer proof for this slot, encoded as 33 consecutive 40-byte values. |
| `--graffiti` | 32 bytes, defaulting to zeros. |
| `--proposer-slashings` and `--attester-slashings` | Respective SSZ operation lists. Omitted lists are empty. |
| `--singles` | Consecutive fixed-width `SingleAttestation` records. Omit for an empty vote pool. |
| `--out` | Required new file for the unsigned block. Existing paths are never replaced. |

For a checkpoint with a pending execution bid, explicitly select one parent variant.

- `--parent-envelope FILE` verifies the signed parent envelope, recomputes its execution hash and checks the candidate bid extends that payload. It obtains parent requests from the verified envelope.
- `--empty-parent` skips the pending payload. The candidate must extend the last accepted execution hash, with empty parent requests.

Omit both arguments at genesis or when there is no pending bid. Neither option chooses a fork for the caller. The caller remains responsible for validating and choosing the execution payload behind the **new** bid and checking data availability.

The [attestation pool](IZAR-POOL.md) uses reward ordering by default. Use `--input-priority` for an already prioritized list or to reproduce archived grouping order. Duplicate votes, votes with no new participation flags in reward mode, and votes beyond the protocol budget are counted separately. An invalid signature or ineligible single vote rejects the entire CLI build.

## Regression test

```sh
make -j3 test-proposal-cli IZAR_PROPOSAL_CAPTURE=../eth-cl-refs/orb-devnet-1
```

The test checks the unsigned SSZ against the signed messages at slots 1, 2 and 134. Those cases exercise genesis, a full execution parent and a skipped payload. It checks root and signature failures, invalid vote and bid inputs, conflicting parent choices, duplicate handling, altered graffiti commitments and output preservation.
