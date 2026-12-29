# Izar block attestation construction

`compute_izar_block_attestations` in [izar_pool.hpp](../include/cl/izar_pool.hpp) builds the `attestations` field of an Izar block from signed `SingleAttestation` inputs. The caller supplies a verified parent state advanced through empty slots to the proposal slot, before block processing. It also supplies any **already validated** attester slashings selected for the block.

```cpp
auto result = cl::compute_izar_block_attestations(
    proposal, singles, body.attester_slashings.items(), cl::IzarVoteOrder::Reward);
body.attestations = std::move(result.attestations);
```

This component performs no key loading, signing, gossip, execution or submission. The caller still validates the complete block, including slashing evidence. The offline replay below runs that consensus transition.

## Selection

The default `InputPriority` follows [Izar validator.md, Attestations](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/validator.md#attestations). It processes the supplied priority order, keeps the first valid vote for each attester and data pair, and emits groups in order of their first selected vote.

- A vote must satisfy the current or previous epoch window, slot, inclusion delay, justified source, payload index and membership rules in the proposal state. The exact XMSS signature must verify for the validator’s public key and the target epoch’s beacon attester domain. Identical adjacent data may share a signing root. Each signature is verified independently.
- Invalid votes and duplicates are counted and skipped. A malformed proposal context, disabled signature verification or an inconsistent slashing budget fails the build. The builder checks the count, ordering and lengths of slashing indices against the supplied signature lists. It reserves space for both sides of each slashing.
- Separate limits apply to total signatures, orbit signatures and groups. The group limit still allows a later vote to join an existing group. An exhausted orbit budget still permits core members.
- Committee bits select committees in ascending committee order. Aggregation bits follow each selected committee’s complete member order. Each XMSS signature is preserved byte-for-byte, sorted by validator index across the entire group.

`Reward` also accounts for the participation flags already earned in the state and credited earlier in the same selection. It prioritizes the previous slot, votes timely for the source, remaining votes targeting the previous epoch, then the current epoch. Within a tier the oldest slot comes first. Within each slot the data with more distinct valid voters comes first. Equal ranks preserve input priority. This follows [Rattle’s signed vote pool](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/pools/src/signed_votes.rs).

## Offline replay

Use the local [Orb devnet 1 archive](ORBIT.md) with the pinned configuration, genesis state and signed block files. No downloads are made by this target.

```sh
make -j3 test-izar-pool IZAR_POOL_CAPTURE=../eth-cl-refs/orb-devnet-1
```

For a shorter branch, supply a trusted parent state root and the ordered signed children directly.

```sh
cache=../eth-cl-refs/orb-devnet-1
build/izar-pool-test "$cache/cl/config.yaml" "$cache/cl/genesis.ssz" \
  0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8 \
  "$cache/blocks/1.ssz" "$cache/blocks/2.ssz" "$cache/blocks/3.ssz"
```

The driver decomposes each archived group into singles, reverses their arrival order within each group and requires byte-identical SSZ on reconstruction. It tests reward order with the group order reversed too. It then substitutes the reconstructed groups into the original signed block and checks all consensus operations, signatures and the post-state root. The Python test pins both terminal roots at slot 192.

The 177-block fixture contains 338 groups, 318 spanning multiple committees. Its 45,608 votes include 5,632 orbit votes and 12 groups targeting the previous epoch. Additional checks cover duplicate and invalid copies, stale votes, wrong membership, already credited flags, slashing and orbit budgets, altered committee and aggregation bits, swapped signatures and invalid branch inputs. The input singles are reconstructed from archived blocks. The test cannot establish what other gossip was available to the original proposers.
