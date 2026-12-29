# Offline Izar execution payload envelopes

`izar-envelope` reconstructs an unsigned `ExecutionPayloadEnvelope` when an already signed Izar beacon block contains the matching local self-build bid. It also computes the envelope's signing root and can verify an archived signed envelope. It has no signer, network client or execution RPC.

## Inputs and output

Supply a trusted Izar post-block checkpoint, its independently authenticated 32-byte state root prefixed with `0x`, the signed child block and the SSZ `NewPayloadRequest` saved by [build-payload --request-out](SELF-BUILD.md). Use the request associated with the bid that was included in this block.

```sh
make -j3 build/izar-envelope
build/izar-envelope "$CONFIG" "$PARENT_STATE" "$PARENT_STATE_ROOT" \
  "$SIGNED_BLOCK" "$REQUEST" --out unsigned-envelope.ssz
```

The command reports the slot, proposer index, beacon block root, execution block hash and envelope signing root. Add `--check SIGNED_ENVELOPE` to require the full archived message and proposer XMSS signature to match before writing. The report's `checked_signature` flag refers to the **envelope**. Verification of the signed beacon block is always required.

Omit `--out` to validate without creating a file. An output path must be new. Only the unsigned envelope SSZ is written. The tool creates no signatures and sends nothing.

## Validation

[assemble_izar_envelope](../include/cl/izar_envelope.hpp) checks the following conditions on private state copies.

1. The parent root, slot and Izar fork must agree with the trusted checkpoint. The signed child must have canonical SSZ fields and pass the full `Chain::apply` transition, including its proposer signature, VRF proof, operations and post-state root.
2. The supplied execution request must reconstruct the signed block's exact self-build bid. The helper checks the execution header hash, timestamp, parent selection, withdrawals, blob gas, ordered commitment hashes and execution requests. The local bid convention allows the payload fee recipient or zero as the unpaid bid address, with zero execution payment. External builders are outside this tool's scope.
3. The payload and requests come from the local request. The verified signed block supplies the beacon and parent roots. The proposer public key comes from the post-state and the signing root uses `DOMAIN_BEACON_BUILDER` at that slot's epoch.
4. If supplied, the signed envelope must agree field by field. The existing signed envelope verifier checks the post-state commitments and XMSS signature and must reproduce the same execution request.

These checks follow [Gloas builder rules](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/builder.md#constructing-the-signedexecutionpayloadenvelope), [envelope matching](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/fork-choice.md#new-execution_payload_envelope_matches_block), [Izar verification](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/beacon-chain.md#modified-verify_execution_payload_envelope_signature) and [Rattle's local builder](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/produce/src/block.rs#L116-L148).

The caller remains responsible for execution validity, KZG proof checks, blob availability and branch selection. The request SSZ does not retain blob data, cell proofs or an authenticated execution engine response. This tool cannot establish that an arbitrary request was previously executed. It checks the signed child’s parent commitment without fetching a parent execution envelope.

## Reproduce the offline checks

```sh
make -j3 test-izar-envelope IZAR_ENVELOPE_CAPTURE=../eth-cl-refs/orb-devnet-1
```

The [pinned Orb capture](ORBIT.md) contains 177 blocks and 176 signed envelopes. The test uses the payload and requests from each capture in place of a live execution build, derives the ordered versioned hashes from the signed bid and obtains the parent root from the verified branch. It compares the complete signed SSZ, verifies the archived signature against the computed signing root and replays the original branch independently. It checked 1,226 commitments, recognized that slot 134 skipped the payload from slot 133 and rejected 26 altered inputs. A separate CLI test constructs the blob-free slot 1 request in Python, checks the unsigned bytes and confirms failed checks leave the output untouched.

For the additional public branch, use a checkpoint at slot 7,813 or 7,814, the subsequent signed blocks through 7,816 and the corresponding `payload/SLOT.ssz` envelopes.

```sh
python3 -B tests/izar_envelope.py build/izar-envelope-test build/izar-envelope \
  --cache ../eth-cl-refs/orb-devnet-1 --checkpoint "$STATE_7813" "$BRANCH_DIR"
```

Starting at 7,813 covers three envelopes and 14 commitments, including a nonempty execution request in slot 7,814 and its consumption by slot 7,815. Both supported starting states and the two terminal roots are pinned in the test.
