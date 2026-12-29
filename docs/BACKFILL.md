# Verify historical execution payload envelopes

A node backfilling the chain before its checkpoint may have the canonical blocks and a recent registry but no state for the old block. The [C++ verifier](../src/backfill.cpp) implements the [Gloas backfill predicates](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/p2p-interface.md) and the [Izar signature rule](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/p2p-interface.md).

## Walk backwards from a trusted child

Use an authenticated registry state from the chain at or after the supplied child and an independently trusted canonical child block root. Supply signed beacon blocks and signed execution payload envelopes as SSZ. Use block roots of the unsigned messages. Walk from each child to its actual parent across missed slots.

```sh
make -j4 build/backfill
build/backfill config.yaml state.ssz "$STATE_ROOT" child.ssz "$CHILD_ROOT" \
  parent.ssz parent-envelope.ssz
```

Append more block and envelope pairs to continue in descending order. Use a literal `-` for a skipped bid. For example, the child at Orb slot 134 skips the bid at 133, and the child at 133 selects the bid at 130. Slots 131 and 132 were missed.

```sh
build/backfill "$ORB/cl/config.yaml" state-135.ssz "$STATE_ROOT_135" \
  "$ORB/blocks/135.ssz" "$BLOCK_ROOT_135" \
  "$ORB/blocks/134.ssz" "$ORB/envelopes/134.ssz" \
  "$ORB/blocks/133.ssz" - \
  "$ORB/blocks/130.ssz" "$ORB/envelopes/130.ssz"
```

The command authenticates the state and child against the supplied roots. If the state's block history still covers the child it checks that match as well. Each child must commit to its parent and the selected execution hash. A skip requires the child to build on the previous execution hash instead. The output gives signature counts, the number of skipped bids and the oldest verified slot and block root. Any failure suppresses the whole result.

## What the result means

The [library function](../include/cl/backfill.hpp) checks an individual selected envelope. The caller authenticates the child root and later state. The verifier checks the bid and envelope fields, execution requests commitment, and the execution hash including the transaction trie. It selects the signature domain at the historical block epoch. A self-build uses the historical proposer's key. A builder key is usable only if its deposit epoch predates the block epoch.

- `Verified` means the envelope signature also passed BLS or XMSS verification.
- `Unavailable` means a missing or possibly reused builder index, or an Izar registry without the old BLS keys, prevented signature authentication. The other checks still apply. Retain the original signature when serving the envelope to a peer.

A known key with a bad signature is always an error. This check assumes the canonical child chain. It does not independently establish consensus finality, validate historical block signatures, execute the payload or establish data availability.

## Reproduce

```sh
make -j4 build/beacon build/backfill build/backfill-test
tools/check-orb.py --only backfill backfill_cli \
  --devnet ../eth-cl-refs/devnet --cache ../eth-cl-refs/orb-devnet-1
```

The [native test](../tests/backfill.cpp) first replays each branch and checks its terminal block and state roots. It then checks 23 Gloas and 121 Orb envelopes using the later states, excluding each tip without a child. Synthetic cases exercise key reuse and the migration to Izar. The [command test](../tests/backfill_cli.py) checks the historical walk and rejection of inconsistent inputs.
