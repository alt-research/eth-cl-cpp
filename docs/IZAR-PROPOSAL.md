# Offline Izar block assembly

[assemble_izar_proposal](../include/cl/izar_proposal.hpp) constructs an unsigned Izar beacon block from a verified parent state, an assigned slot and typed proposer inputs. It derives the proposer index, parent block root, post-state root, block root and proposer signing root. Its inputs contain no reference block header, proposed state root or proposer signature.

## Constructing a candidate

Advance the verified parent state to the intended proposal slot before assembly. Pass the independently expected parent beacon block root and the selected execution payload bid, VRF proof, graffiti, parent execution requests, slashings and candidate single attestations.

```cpp
cl::Shared shared;
auto state = verified_parent_state;
cl::Step view(spec, state, shared);
view.process_slots(proposal_slot);
auto candidate = cl::assemble_izar_proposal(view.s, std::move(state), parent_root, inputs);
```

The assembler runs on its own state copy. The caller can move a disposable state into the call as above. It checks the current fork, parent header and historical root, verifies the assigned proposer, and runs the [Izar attestation pool](IZAR-POOL.md). Reward ordering is the default. Set `inputs.order` to `IzarVoteOrder::InputPriority` when the supplied votes already have a priority order. The result reports selected, invalid, duplicate, unrewarded and over-budget votes.

The body must round-trip through Izar SSZ. This catches fields that are present in a C++ object but absent from the signed SSZ schema. The assembler processes the unsigned block with normal consensus verification enabled. It validates the bid and parent request commitments, the VRF proof and operations, then settles the queued signature checks. An external bid must carry the builder’s valid XMSS signature. A self-build requires a zero signature and zero value.

Only after processing succeeds does it set the block’s state root from the resulting beacon state. It checks that the new block root equals the root of the reconstructed state header and computes the signing root under `DOMAIN_BEACON_PROPOSER`. This follows [Izar validator.md](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/validator.md#state-root) and [Rattle’s block construction](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/produce/src/block.rs#L151-L241).

This component expects the caller to choose the branch, bid and execution inputs. It does not build or execute an execution payload, verify blob availability, create a VRF proof, access keys, sign a block or publish anything. A commitment in a bid cannot establish whether the builder will reveal its payload.

## Reproduce the checks

```sh
make -j3 test-izar-proposal IZAR_PROPOSAL_CAPTURE=../eth-cl-refs/orb-devnet-1
make -j3 test-izar-proposal-vectors IZAR_PROPOSAL_VECTORS=../eth-cl-refs/vectors/tests
```

The Orb test uses the [cached devnet capture](ORBIT.md). It starts from the pinned genesis and takes the proposal slot from the bid. It extracts signed single votes in descending validator order and obtains the full parent’s requests from its verified signed envelope. The pool reconstructs committee bits, participation bits and signature order. The driver compares the resulting unsigned candidate with the archived message, verifies the archived proposer signature against its computed signing root, requires identical signed SSZ bytes, then replays those reconstructed bytes independently through `Chain::apply`.

The pinned capture matched 177 signed blocks, 338 groups, 45,608 votes and 176 execution envelopes. Slot 134 builds on block 133 while skipping its payload. Both slot 192 terminal roots must match. All these bids were self-builds. The checks include rejected VRF proofs, wrong bids and parents, bad request commitments and altered signatures. Changing only graffiti must produce different state, block and signing roots, and the original proposer signature must fail on that candidate.

The `izar/sanity/blocks` fixtures from consensus-spec-tests v1.7.3 cover 79 signed positive cases across both presets, including four external bids and 311 slashings. Of 107 signed fixture blocks, 98 match the proposer output byte-for-byte. Nine operation tests contain repeated groups that the proposer rules combine. For those, the driver checks equality of the distinct signed votes and verifies the original signed transition separately. It also checks all 35 negative fixtures and expects seven otherwise-positive cases with signature checks disabled in their metadata to fail under full verification.

### Optional nonempty request check

A separate archived Orb branch includes nonempty parent requests. With the public slot 7,814 state, signed blocks `7815.ssz` and `7816.ssz` and the corresponding envelopes in `payload/`, pass the state path and branch directory together.

```sh
python3 -B tests/izar_proposal.py build/izar-proposal-test \
  --cache ../eth-cl-refs/orb-devnet-1 --checkpoint STATE_7814.ssz BRANCH_DIR
```

The driver pins the starting state root and both terminal roots for this two-block branch. It reconstructs 509 additional votes across four groups. All of these checks run offline.
