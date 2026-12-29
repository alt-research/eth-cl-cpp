# From a locally built payload to an unsigned proposal

`build-payload --bid-out FILE` writes a Gloas, Heze or Izar
`SignedExecutionPayloadBid` in SSZ. The signature field holds the self-build
sentinel. `--request-out FILE` retains the corresponding `NewPayloadRequest` SSZ,
including execution payload, versioned hashes, parent beacon root and execution
requests. Either output can be requested on its own. The request excludes the
blob data and cell proofs. Retain the full `BuiltPayload` in a node that needs
to construct data columns.

Both options use the [authenticated Bogota build sequence](BUILD-PAYLOAD.md).
**Fork choice selects the supplied execution parent on the connected EL.**
Use an isolated execution database. The tool exports only after local checks
and a matching `VALID` response from `engine_newPayloadV6`. It leaves the
candidate unselected. There is no signing, validator key access or publication
of the candidate.

Each destination must be new. A complete temporary file is synchronized and
hard-linked into place without replacing existing paths. The destination
filesystem must support hard links. When both files are requested, the request
appears first. A later write failure can leave that file alone. Require a
successful command exit before consuming a pair.

## Proposal inputs

Use an authenticated post-block state and a later slot. Supply the same
parent choice to both tools. The following example assumes the disposable
execution database already contains the selected parent, an active Bogota
schedule, and an existing VRF reveal for this proposer and slot.

```sh
build/build-payload --config "$CONFIG" --state-root "$ROOT" --slot "$SLOT" \
  --parent-envelope "$PARENT" --fee-recipient "$RECIPIENT" --target-gas-limit "$GAS" \
  --bogota-time "$BOGOTA" --execution-endpoint "$LOCAL_ENGINE" \
  --execution-jwt-secret "$TEST_JWT" --kzg-setup .deps/c-kzg/src/trusted_setup.txt \
  --request-out request.ssz --bid-out bid.ssz "$STATE" &&
build/izar-proposal build "$CONFIG" "$STATE" "$ROOT" "$SLOT" \
  --parent-envelope "$PARENT" --bid bid.ssz --vrf "$VRF" --out unsigned.ssz
```

For an explicitly skipped pending bid, use `--empty-parent` in both tools and
supply the included parent's number and gas limit to `build-payload`. The
caller chooses the parent and supplies any inclusion-list transactions.
The example assembles an Izar proposal without votes. It does not choose
an auction winner or schedule a validator duty.

## Validation and conventions

`cl::self_build_bid` receives a verified parent state advanced to the proposal
slot, before applying parent requests. Supply a locally validated execution
request and KZG commitments, as returned by `cl::build_payload`. The bridge
recomputes the execution header hash, checks the slot, parent root, timestamp,
blob gas and ordered versioned hashes, then runs the consensus parent,
withdrawal and bid rules on a private state copy. The caller is responsible
for EL execution and the KZG proof checks. A header hash alone cannot establish
those results.

[Gloas](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/validator.md#signed-execution-payload-bid)
uses builder index `UINT64_MAX`, value zero and the BLS point at infinity.
[Izar](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/validator.md#signed-execution-payload-bid)
uses the all-zero XMSS signature. Execution payment is zero in either case.
The EL's block value stays outside the bid. The default unpaid bid address
matches the payload fee recipient, as in
[Lodestar](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/packages/beacon-node/src/chain/produceBlock/produceBlockBody.ts#L360).
`--zero-bid-recipient` reproduces
[Lighthouse's zero-address convention](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/beacon_chain/src/block_production/gloas.rs#L979)
without changing the execution fee recipient.

## Offline checks

```sh
make -j4 build/beacon build/build-payload build/izar-proposal build/self-build-test
python3 -B tests/self_build.py build/self-build-test \
  --cache ../eth-cl-refs/orb-devnet-1 --devnet ../eth-cl-refs/devnet
python3 -B tests/build_payload.py build/beacon build/build-payload build/eth-cpp-orb-local \
  --cache ../eth-cl-refs/orb-devnet-1 --proposal build/izar-proposal
```

The first test replays signed captures, checks their block and state roots,
and compares reconstructed bids byte for byte. The Orb prefix supplies 176
envelopes for 177 blocks, including the empty parent at slot 134. The Gloas
fixture supplies 24 envelopes across the fork. Together these cover 1,508
commitments and 33 rejection cases. Captured commitments come from the
authenticated blocks. The optional `--checkpoint STATE_7814 ARCHIVE_DIR`
adds the two Orb bids at slots 7815 and 7816 with a nonempty parent request.

The second test builds a fresh payload with disposable loopback `eth-cpp`,
checks both SSZ outputs, extracts the slot-2 VRF from an authenticated public
block and feeds the new bid into the unsigned proposal assembler. It checks
full and empty parent builds, output collisions, and 20 bad Engine replies.
