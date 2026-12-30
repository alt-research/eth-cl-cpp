# Design and reference map

## Importing a block

1. Read the message offset of a signed SSZ block and bounds-check the slot there. Pick its schema from the fork schedule. The canonical offset is 100 bytes through Heze and 2,268 bytes in Izar. Check the outer offset, the gap and the parent before advancing state.
2. Resolve the previous Gloas bid against the child when envelopes are enabled. Switch the state through each intervening slot, epoch and upgrade in order.
3. Apply the block to a private mutable state. The block header already stores the body root. Restoring the advertised state root in a copy of that header gives the signing root without another pass over the transactions.
4. Check signatures and the computed SSZ root. Where enabled, ask the Engine API to validate the payload. No failed session can be reused. The checkpoint file is replaced only after the complete input or the remote target passes.

## Costs and invariants

The shared type visitors describe the active fields, fixed sizes, dynamic offsets, encoding and Merkle leaves for each fork. A progressive container also commits to its active fields. Tracked SSZ sequences retain 64-chunk roots. For progressive lists the first three subtrees have 1, 4 and 16 chunks, so page zero starts at chunk 21. Each edit invalidates the corresponding page and top root. Appends and pops invalidate partial pages, too. Changing forks discards old pages. The unit tests compare each cache with the uncached generic tree.

Through Heze a validator page hashes all public keys in one batch, then the eight fields per validator one level at a time. Each validator has its own public key and withdrawal credential pair. The other three field pairs can repeat across adjacent validators. The page builder compares both fields for equality before reusing a pair root. Adjacent rows with identical epoch fields also share their upper subtree. These indices expire at the end of each page. Fully distinct pages use the full scratch arrays. Hashtree chooses the CPU implementation. Ordinary SHA-256 and BLS verification use blst. Public keys are decoded and subgroup checked once per validator index. This cache is private to one append-only branch. Sharing it across competing branches would require a different key. A separate open-addressed table resolves validator indices by their full keys.

A pool owned by the calling thread divides large page ranges and disjoint shuffle pairs. Each shuffle round finishes before the next begins. Sorted unique attesting indices allow independent public-key cache writes, followed by reduction of the partial sums. Verification checks each signature separately. Exceptions are forwarded after workers finish. The pool size includes the caller. The transition itself stays ordered.

## Izar

The validator registry keeps the replacement fields in immutable shared objects so earlier states carry no duplicate keys. The progressive SSZ layout commits to the public key, VRF root, execution address and maximum effective balance. A separate representation of the key with an eight-byte zero prefix lets execution requests use their existing 48-byte fields. The key index is rebuilt when the representation changes.

The upgrade applies finalized registrations, resolves pending payments and consolidations, and recalculates proposer, payload and attestation duties. The core and orbit share a committee shuffle. Only core participation can justify a checkpoint. A sampling adjustment scales the orbit's rewards. The rolling attesting sets cover the previous, current and next epochs.

The signature verifier checks each attester's leanXMSS signature against the sorted validator indices. It also checks proposers, slashings, external bids and signed envelopes. A SHAKE256 proof binds a RANDAO reveal to its validator and slot. No validator signing keys are needed for this workflow.

## Reference checkouts

Run `tools/references.sh ../refs` to fetch the exact commits listed in [references.tsv](../tools/references.tsv). This is optional. External clients, archives, captures and credentials are excluded from this tree. The review focused on the following portions of client implementations, their docs and their tests. The checkout list records the projects reviewed in December 2026.

| Checkout | Reference path | Design or test question |
| --- | --- | --- |
| consensus-specs | `specs/`, `tests/formats/` | Fork-specific validity rules and expected fixture outputs |
| beacon-APIs, execution-apis | `apis/`, `src/engine/` | Header and binary block routes, payload versions and status checks |
| rattle-base and rattle | `crates/types`, `crates/transition`, `docs/CLIENTS.md` | Porting basis, rule decomposition and differential replay |
| lighthouse | `consensus/state_processing/src/block_replayer.rs`, `testing/ef_tests/src/cases/transition.rs` | Slot advancement and state verification during replay |
| prysm | `beacon-chain/core/transition/transition.go`, `beacon-chain/core/fulu/transition_test.go` | Separating state updates from signature checks |
| nimbus-eth2 | `beacon_chain/spec/state_transition.nim`, `tests/test_gossip_transition.nim` | Fork dispatch and validation boundaries |
| teku | `ethereum/spec/.../logic/StateTransition.java`, `EpochCachePrimerTest.java` | Epoch cache lifetimes |
| lodestar | `packages/state-transition/src/stateTransition.ts` | Ordering of slot, block and root validation |
| grandine | `transition_functions/src/fulu/state_transition.rs`, `attestation_rewards.rs` | Attestation accounting and block validation |
| erigon | `cl/transition/machine/transition.go`, `cl/transition/epoch_transition_test.go` | Transition interfaces and epoch tests in Caplin |
| ream | `crates/common/consensus/beacon/src/electra/beacon_state.rs`, `testing/ef-tests/src/macros/ssz_static.rs` | Type dispatch in the static vector runner |
| lambda_ethereum_consensus | `lib/lambda_ethereum_consensus/state_transition/cache.ex`, `test/unit/state_transition/misc_test.exs` | Cache keys and consensus helper tests |
| ethlambda | `crates/blockchain/state_transition/src/beacon/stf/fulu.rs` | Reuse of the block body hash and signature collection |
| ethlambda | `crates/net/engine/src/client.rs`, `tests/wire_smoke.rs` | Capability negotiation and V5 argument order |
| ethrex | `crates/networking/rpc/engine/{mod,payload}.rs`, `tooling/partial/src/light_client/sync.rs` | Capability list format, payload-version checks, Engine status handling and [Sepolia light client verification](LIGHT-JSON.md) |
| eth-cpp | `src/orbit.cpp`, `tools/orbit.py`, `tests/orbit.py` | Separate execution replay, ancestry and commitment checks against Orbit RPC |

The remaining checkouts supply network presets, SSZ and API references, execution-side context and build dependencies. Reading a client's tests does not establish its performance. The paired benchmark requires a matching workload and byte-identical post-states.

## Testing boundaries

State cases compare serialized SSZ byte for byte, then compare the cached root with the root of a freshly decoded expected state. Invalid cases must reject. Static cases also check the reference root and exact encoding. The harness is separate from the CLI, so test-only execution and signature settings cannot be selected by a node operator.

`python3 tests/network.py build/beacon CAPTURE` uses a saved 39-block Fulu to Gloas devnet fixture containing `config.yaml`, `states/start.ssz`, `states/before.ssz`, `blocks/` and `envelopes/`. The test checks JWT authentication, method negotiation, 15 V4 calls, 24 V5 calls, the resulting SSZ, and preservation of an existing checkpoint after malformed input or a negative Engine response. The capture is external. It also checks a missing payload method, a malformed capability entry, a mismatched JSON-RPC id and a wrong latest valid hash.

The [Orbit test](ORBIT.md) uses the published eth-cpp replay interface and compares each execution commitment. `tests/engine_peer.py` starts a disposable eth-cpp server on a loopback port and checks capability negotiation with valid and invalid JWT keys.

## Payload and header checks

The execution header verifier sorts RLP list indices by their encoded byte order. Keys 1 through 127 precede the encoding of zero. Larger keys follow zero. A Merkle Patricia trie encodes short child nodes inline and uses Keccak-256 for longer children. The header check covers the transaction root and, as forks activate, withdrawals, parent beacon root, requests, block access list and slot. Both Engine requests and the local header hash use the same typed execution request encoder.

The light client stores the beacon header and a verified execution commitment independently of the container layout in which they arrived. It checks each proof using the slot's generalized index and requires any leading padding to be zero. Sync signatures use the fork of the slot preceding the signature. Participation and committee periods control optimistic and finalized updates separately. The conformance runner exercises the specified timeout rule. The user-facing light command never forces a checkpoint.

## Branches and gossip validation

The fixed-fork store tracks state snapshots for competing branches, realized and unrealized checkpoints, latest votes, equivocations, proposer boost, payload status, optimistic execution and confirmation. Empty and full payload choices split below a pending block from Gloas onward. A caller can [prune finalized history](PRUNING.md) between operations. Retained entries still own full snapshots. Stalled finality, a large recent branch set and deferred pruning can exhaust memory. Persistent recovery, fork-boundary handling in the store and a network event loop remain open.

`ForkChoice::attestation_data()` prepares an unsigned vote at the store clock from Electra onward. It takes the [justified source and epoch boundary](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/phase0/validator.md#attestation-data) from the selected branch. When empty slots cross an epoch, the store advances a private copy to its start. Within one epoch, neither checkpoint changes during empty slots, so this path avoids copying the state.

[Electra](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/electra/validator.md#construct-attestation) and Fulu use index zero. From [Gloas](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/validator.md#attestation), a same-slot vote supports the pending block with index zero. An older block uses index one only for the selected full branch. The [optimism check](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/optimistic-sync.md#modified-is_optimistic) follows the bid's parent payload for pending or empty nodes and the block's own payload for full nodes. A caller can still use the conservative single-argument query to check either dependency. The store refuses an optimistic selection, a fallback without a viable branch, an out-of-history gap or a different scheduled fork. See the [Orb replay](ORB-VALIDATOR.md#unsigned-votes-for-skipped-slots) for the limits of this API.

The gossip validator checks typed messages against this store and a separate arrival clock. It distinguishes rejection from temporary or duplicate-message suppression. Signature and proof checks complete before recording a successful vote. A caller supplies KZG settings for blob and column checks. The light collector derives branch-specific updates from verified post-states and prunes abandoned entries at finalization. Neither component is automatically invoked by the single-chain HTTP follower.

The Engine test also checks failed capability negotiation, INVALID, mismatched latest-valid hash, a non-null payload ID and a tampered source target. The last case must send no fork-choice update. The authenticated Orbit test checks persisted execution history across a server restart.

## Peer message encoding and stored history

The framing helpers in `src/wire.cpp` validate SSZ-snappy lengths before allocating the output, cap compressed bytes at the consensus limit, and check each frame's masked CRC32C. Requests require EOF. A payload reader consumes one frame sequence and leaves subsequent responses in the input span. The writer uses legal uncompressed chunks. Raw gossip messages use block Snappy, with fork-specific topic handling for message IDs. These helpers operate on buffered messages. Network transport, peer limits, stream timeouts and gossip publication remain separate work.

The KZG adapter generates the 128 extended cells of a blob with optional proofs and verifies received sidecars using c-kzg. Callers remain responsible for acquiring the required columns. The deposit frontier stores one subtree per set bit in the deposit count. The EIP-3076 component merges imports into a temporary history, then replaces the in-memory map only after the complete file passes. The separate [Orb attester journal](JOURNAL.md) adds durable one-key reservations and an exclusive local lock. It cannot coordinate independent copies of the directory.

## Fork boundaries and validator checks

The schedule selects fork digests, including blob parameter changes. The [request and response codec](REQRESP.md) checks protocol IDs, fork-specific metadata, context bytes, limits and request association. Topic dispatch operates before typed gossip checks. The block importer, gossip handler and fork-choice store consult the configured attester-slashing cutoff. The mainnet default is epoch 501248, with the Izar rules taking over at their activation. The gas-limit checks on bids use the proposer preference. These checks alone do not implement live block production.

The [Orb attester](ORB-VALIDATOR.md) verifies a single branch from a recent public state. It requests a block by the child header root and independently applies that block to the parent. This checks the scheduled proposer as well as the proposer signature. It requests vote data in parallel with the block and compares checkpoints and committee membership against the resulting state. Epoch planning and signing use different copies of the state. A late, missing or changed head cannot authorize a signature.
