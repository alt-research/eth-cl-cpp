# Izar PTC votes in fork choice

**Izar removes `payload_attestations` from the signed beacon block.** The [proposer specification](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/validator.md#payload-attestations) and [block schema](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/beacon-chain.md#beaconblockbody) require this change. [Rattle’s proposer](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/pools/src/contents.rs#L166-L175) likewise stops including payload votes at Izar. An archived Izar block can establish committee membership but cannot reveal how its members voted.

The [offline pool](../include/cl/ptc_pool.hpp) records signed `PayloadAttestationMessage` inputs for a single verified block. Its four status groups are local views for inspection. They have no SSZ representation in the block. The separate [PTC preparation tool](PTC.md) constructs the data a validator would sign.

## Recording and reading votes

Construct `IzarPtcPool` with the validated post-block `Step` and the expected beacon block root. The pool reconstructs the block root, checks the fork and snapshots committee keys and all seat positions. It caches one signing root for each pair of payload timeliness and blob availability flags.

- For a message arriving over gossip, run `Gossip::check` first. The [gossip rules](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/p2p-interface.md#modified-payload_attestation_message) admit the first valid message for each validator and slot and ignore repeats.
- `record(message, current_slot)` implements the [fork-choice handler](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/fork-choice.md#modified-on_payload_attestation_message). It requires the known block, current slot, committee membership and a valid XMSS signature under `DOMAIN_PTC_ATTESTER`. A vote for a different slot of the known block returns false. Other invalid inputs raise `Invalid` without changing any seats.
- A valid message updates every seat owned by its validator. A direct fork-choice update can replace a previous status. Replaying the same message leaves the seat weights unchanged.
- `status(present, available)` returns ascending distinct validator indices and ascending seat positions. `seat_votes()` preserves unvoted seats as empty optionals.
- `overrules_empty_child(payload_verified)` checks the PTC condition for overriding a boosted proposal that builds on an empty parent. It requires local payload verification and a strict majority on **both** axes. On each axis, favorable votes must exceed opposing votes by more than `floor(PTC_SIZE_IZAR * PROPOSER_SCORE_BOOST / 100)`. Absent voters contribute to neither side. The full head decision remains with fork choice.

## Offline verification

```sh
make -j3 test-ptc-pool \
  PTC_POOL_VECTORS=../eth-cl-refs/vectors/tests \
  PTC_CAPTURE=../eth-cl-refs/orb-devnet-1
```

The two inputs can also run separately.

```sh
python3 -B tests/ptc_pool.py build/ptc-pool-test --vectors ../eth-cl-refs/vectors/tests
python3 -B tests/ptc_pool.py build/ptc-pool-test --cache ../eth-cl-refs/orb-devnet-1
```

The signed consensus-spec-tests v1.7.3 vectors cover 34 minimal and 34 mainnet cases. Across both presets, 420 message events were accepted, 16 rejected and 14 ignored. The tests compare the pool with each expected seat vector and the existing fork-choice result, including repeated assignments, replacement votes, all four status pairs, missing members and the strict boost threshold. Synthetic mutations check that an invalid replacement leaves the previous status intact.

The [Orb replay](ORBIT.md) validates the pinned genesis, all 177 signed blocks through slot 192 and both terminal roots. It checks 5,664 committee seats and verifies that zero votes can be recovered from the blocks. Deliberately filling the legacy in-memory field leaves the signed bytes unchanged and fails the proposer check. The Orb archive supplies no live PTC gossip. These tests use no signing keys, network services or execution engine.
