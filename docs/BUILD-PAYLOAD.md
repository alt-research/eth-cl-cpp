# Unsigned Bogota execution payload construction

`build-payload` prepares one execution candidate from a trusted Gloas or later post-block SSZ state and a caller-selected parent. It uses the authenticated Engine API. **The initial fork-choice call can change the execution head and labels.** Use an isolated execution database for testing. The command leaves the candidate unselected and does not sign a bid, sign an envelope, produce a beacon proposal or publish to peers.

## Engine sequence

The [Bogota API](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/bogota.md) changes fork choice and payload submission. Retrieval uses the [Amsterdam getPayload V6 response](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/amsterdam.md#engine_getpayloadv6).

1. Require an active `--bogota-time` and all three methods in `engine_exchangeCapabilities`.
2. Send `engine_forkchoiceUpdatedV5` with the selected execution parent, optional safe and finalized hashes, PayloadAttributesV5 and null custody columns. Require a matching valid head, a true inclusion result and an eight-byte payload ID.
3. Call `engine_getPayloadV6` with that ID. Decode the payload, execution requests, value, builder preference and blob bundle. Check the timestamp, slot, parent hash and number, fee recipient, withdrawals, RANDAO and the gas limit compatible with the target. Recompute the execution header hash, including transaction and withdrawal trie roots, parent beacon root, execution request and block access list commitments.
4. Resubmit the checked candidate using `engine_newPayloadV6` with its versioned blob hashes, parent beacon root, ordered request bytes and the same inclusion list. Require `VALID`, the matching hash and `inclusionListSatisfied=true`. Report the block hash, SSZ payload root and execution request root.

The execution client checks transaction execution, blob references in transactions and inclusion-list satisfaction. For nonempty blob bundles, supply `--kzg-setup FILE` with the pinned Ethereum ceremony transcript. The CL recomputes each commitment and all cell proofs before submission. The Orb test covers a transaction without blobs. A separate disposable chain exercises a complete blob build with the same Engine and KZG implementation.

## Parent selection

Supply `--state-root HASH` from a trusted source and choose a later `--slot N`. The CLI advances a private copy of the state. It derives the parent beacon root, timestamp and RANDAO mix locally. For a post-block state with a pending bid, choose exactly one variant.

* `--parent-envelope FILE` verifies the signed parent envelope and its execution block hash before applying its requests and computing withdrawals. The execution database must already know that parent.
* `--empty-parent --parent-number N --parent-gas-limit N` keeps the last included execution parent and uses the state's existing expected withdrawals. Supply the number and gas limit of that execution parent. These fields are also needed for synthetic anchors without a pending bid.

The caller supplies the parent decision, safe and finalized labels, fee recipient, target gas limit, and any locally collected inclusion transactions. Defaults for both optional labels are zero. Repeat `--include TXFILE` for raw transaction bytes within the CLI's 8192-byte aggregate limit. No live PTC, inclusion-list collection or auction runs here. The execution client receives the request immediately. This is a one-shot build with no proposal timing scheduler.

## Offline integration

Run the following with the cached Orb prefix and a standalone copy of a Bogota-capable `eth-cpp` executable.

```sh
make -j4 build/beacon build/build-payload
python3 -B tests/build_payload.py build/beacon build/build-payload build/eth-cpp-orb-local \
  --cache ../eth-cl-refs/orb-devnet-1 --jobs 3
```

The test creates a fresh disposable loopback execution server and imports the signed Orb slot-1 block and envelope. It builds an unsigned slot-2 candidate with one public transaction taken from the slot-3 capture, checks all four RPCs and verifies that the canonical execution head stays at height 1. It also builds with the slot-2 bid skipped, and replays mutated responses to exercise rejection paths.

With the tested execution binary (`98c42fb38c8ce8416e29dcbc67bdbd5bd32924e92a48abb11d8d71c40f954783`), an FCU that selects execution genesis directly returns a valid hash but a null inclusion result. The builder rejects that response. Selecting the imported first execution block returns a true inclusion result and allows the complete round trip.

## Blob fixture

The [public Geth-signed blob fixture](https://github.com/jiayaoqijia/eth-cpp/blob/89faae25c689e13ce615572e2459604095403ed1/tests/blob.json) uses chain ID 31337. Its SHA-256 digest is `7bb3bae3499a64513663036238e43e0c8358fbe50aa097cebe611624798672cc`. Use that file with the pinned KZG setup and a standalone Bogota-capable execution binary.

```sh
make -j4 build/build-blob-test
python3 -B tests/build_blob.py build/build-blob-test build/eth-cpp-orb-local \
  --fixture ../eth-c++/tests/blob.json --setup .deps/c-kzg/src/trusted_setup.txt
```

This test uses a synthetic local genesis with chain ID 31337, inert request contracts and a funded fixture sender. It starts a fresh loopback-only `eth-cpp` process and bootstraps an empty execution parent before testing the builder. The test reconstructs the published transaction wrapper, checks its pinned digest and loads it into that isolated pool. It creates no signatures.

The actual execution client builds the slot-2 candidate. The CL recomputes the commitment and 128 cell proofs from the 131072-byte blob, derives its versioned hash and resubmits the candidate for execution validation. The test checks the entire returned bundle against the fixture, the versioned hash sent to the Engine and the unchanged canonical head. It then replays the recorded response with a changed blob, changed commitment, changed first or last proof, and a truncated proof list. Each mutation must fail before `newPayload`. One trusted setup is reused across all six cases.
