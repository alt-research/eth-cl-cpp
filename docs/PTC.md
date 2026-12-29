# Offline Izar payload timeliness votes

`ptc-prepare` verifies a signed Orb devnet 1 block and its signed execution envelope, then constructs one unsigned `PayloadAttestationMessage` for a validator in the slot’s payload timeliness committee (PTC). It runs offline, has no signing key or journal input and submits nothing. The [running Orb attester](ORB-VALIDATOR.md) has no PTC duty loop.

## Reproduce an archived observation

Start with the cached [Orb devnet 1 capture](ORBIT.md) containing `cl/config.yaml`, `cl/genesis.ssz`, `blocks/1.ssz` and `envelopes/1.ssz`. This example uses the public first block. The arrival times and blob availability are test inputs. The archive cannot establish when a validator saw the data.

```sh
make -j3 build/ptc-prepare
cache=../eth-cl-refs/orb-devnet-1
build/ptc-prepare "$cache/cl/config.yaml" "$cache/cl/genesis.ssz" \
  0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8 \
  "$cache/blocks/1.ssz" 1 \
  0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67 \
  19855 "$cache/envelopes/1.ssz" 4900 5000 available
```

The two roots are the trusted **parent state root** and expected **child block root**. The decimal fields after the signed envelope path give its arrival time and the observation time, both in milliseconds since slot start. The final argument must be `available` or `unavailable` for the block’s blob data.

For this example validator 19855 occupies one of the 32 seats at slot 1. Both vote flags are true. The signing root is `0x27183c033c0e02b7436d5749fa744c1521c75e50f29383cc8e6e1534086bb625`. The output also includes the validator’s public key and hex SSZ of the unsigned message. Its 2,264-byte signature field is zero. The first 50 bytes are a little-endian validator index and 42 bytes of `PayloadAttestationData`.

Append `--check FILE` to validate a separate signed SSZ message against the same block, slot, validator and observation. Only a valid XMSS signature sets `checked_signature 1`. A mismatch exits with a failure and emits no candidate message.

## What the check establishes

- The network, fork and genesis must match Orb devnet 1. `Chain::apply` checks the signed child, including its link to the trusted parent, assigned slot, consensus transition, signatures and resulting state root. The reconstructed child root must match the supplied head.
- `Chain::finish` verifies the envelope’s block reference, builder or self-builder signature, bid, parent, slot, requests, withdrawals, timestamp and execution block hash. Even a late envelope must verify. Missing or invalid envelope files cause failure.
- The current PTC in the verified post-state must include the active, unslashed validator. A repeated seat still requires only one message. The signature covers the data alone. Its domain is `DOMAIN_PTC_ATTESTER` (`0x0c000000`) combined with the Izar fork version and genesis validators root.
- Orb’s payload deadline is 6,000 ms. An envelope at exactly 6,000 ms is late. The vote deadline is 9,000 ms. Before then both flags must be true. At the deadline all four combinations are possible. Observations past the deadline and arrivals after the stated observation are rejected.

The caller must supply trusted anchors, measured arrival times and a local data availability result for that head. This tool cannot establish canonicality, finality or actual blob availability. Execution block hash verification does not execute transactions. The command requires a signed envelope even for testing a late payload. Synthetic tests separately cover an absent envelope.

## Offline tests

```sh
make -j3 test-journal test-ptc-sign
make test-ptc-prepare PTC_CAPTURE=../eth-cl-refs/orb-devnet-1
```

The archive test also uses `envelopes/2.ssz` to check rejection of another block’s envelope. It independently constructs the expected wire bytes and signing roots for all four status pairs, then checks wrong parent, signature, membership, timing and message inputs.

The signing test uses only the disposable height-11 XMSS fixture in a temporary [journal](JOURNAL.md). Leaf 3 signs the first PTC message, leaf 4 signs a beacon attestation, and a failed PTC signing attempt consumes leaf 5. After restart the same slot is refused and later PTC messages use leaves 6 through 8. Python independently computes the SSZ signing roots and expected journal bytes.

The signing rules follow the pinned [Gloas validator instructions](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/validator.md#constructing-the-payloadattestationmessage), [Izar EIP-8530 changes](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/validator.md#constructing-the-payloadattestationmessage) and Rattle’s [payload vote domain](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/validator_core/src/signing.rs#L367-L370) and [early vote rule](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/bin/validator/src/payload_committee.rs#L48-L73).

### Optional cross-check with Rattle

The following offline check uses a local checkout of the pinned Rattle commit and a Rust compiler supporting edition 2024. The normal build and tests have no Rust dependency. The check compiles only the reference hash and XMSS libraries in a temporary directory and asks Rattle to verify all four C++ signatures against the independently checked signing roots.

```sh
python3 -B tests/ptc_sign.py build/ptc-sign-test --rattle ../eth-cl-refs/rattle
```
