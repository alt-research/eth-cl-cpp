# Beacon request and response streams

`cl::rpc` in [reqresp.hpp](../include/cl/reqresp.hpp) accepts a negotiated method and SSZ-snappy buffers. It works at the level of a half-closed request stream and individual complete response chunks. It relies on [the framing codec](../src/wire.cpp). Peer discovery, libp2p negotiation, buffering fragmented reads, deadlines, peer limits, backfill and serving a database remain transport or application work.

## Usage

Construct a `Spec` with the network schedule and set its active fork to the one in effect at negotiation. Match the complete negotiated name with `protocol`. Use `Request::write` on the requesting side and `Request::read` on the receiving side. For a status handshake use `check_peer` with the wall-clock epoch, genesis validators root and the locally finalized block root for the peer's advertised finalized epoch if known. Status encoding alone does not establish peer compatibility.

```cpp
using namespace cl;
rpc::Request request{rpc::Protocol::BlocksByRange, wire::BlocksByRange{start, 32, 1}};
Buffer outgoing = request.write(network);
rpc::Response response(network, genesis_validators_root, request);
View stream = received;
while (!stream.empty()) {
    auto chunk = response.read(stream);
    if (auto *error = std::get_if<rpc::Error>(&chunk))
        throw Invalid("peer error");
    process_block(std::get<SignedBeaconBlock>(chunk));
}
response.finish();
```

A responder uses its own `Response` and calls `write` for each chunk. A failure terminates the stream. Call `finish` at EOF to catch missing unary replies. Both directions check the same sequence rules. A receiver should verify each returned object before proceeding, including signature and state transition checks, KZG verification with the correct commitments, execution validation, or light-client verification as appropriate. Error messages are untrusted bytes.

Pass `rpc::ReadOptions` as the second argument to `Response::read` to bound a series of responses or keep the original SSZ. Use `{.remaining = &budget, .ssz = &bytes}` with a `usize` and a `Buffer`. Either pointer may be omitted. The decoder checks the declared uncompressed length against the budget before decompression. Only an accepted success chunk debits the budget and replaces the buffer. A peer error or rejected chunk leaves both unchanged. [Range sync](RANGE-SYNC.md) uses the bytes to avoid serializing decoded blocks and envelopes again. [Backfill](BACKFILL.md#fetch-a-historical-branch) shares one budget across streams.

## Transport checks

The [stream reader](../src/local_stream.hpp) for Unix sockets and native libp2p checks each success chunk's declared SSZ length against `rpc::response_bounds` before reading its compressed body. It derives the bounds from the method, network and fork context. Status v1 requires 84 bytes and v2 requires 92. Error payloads are limited to the smaller of 256 bytes and the network payload cap. Range sync requires clean EOF after a valid Status reply before selecting that peer. A peer's finality claim cannot replace the trusted roots.

The [native requester](LIBP2P.md#peer-initiated-control-streams) can receive a separate Status on the same connection while its own request is pending. It also serves Ethereum Ping and fork-appropriate Metadata. After protocol negotiation, each of these incoming requests must fit in 256 framed bytes and end with a write half-close. The requester checks an incoming Status against the negotiation fork, local clock and known finality before replying with its original local Status. Only the reply to the outbound request enters peer selection. See [clock selection](LIBP2P.md#choosing-a-negotiation-clock) for `range-sync --wall-clock`.

## Coverage

- Status v1 and v2, Ping, Goodbye and Metadata v1 through v4. Metadata requests have no body.
- BeaconBlocksByRange and BeaconBlocksByRoot v1 and v2, and BeaconBlocksByHead v1. V1 block responses carry Phase 0 data. Both range versions enforce ascending slots and consecutive parent roots, allowing skipped slots. By-head walks start at the requested root and follow parents backwards.
- Blobs, columns and execution payload envelopes by range and by root. The component verifies the dimensions, requested identifiers, order and inclusion proofs where available. Gloas column commitments must come from the corresponding block. Count and ordering checks cannot establish that a peer returned all available data.
- Light bootstrap, updates by range, finality and optimistic updates. Range updates are indexed by the attested period. Contexts follow the attested header even across fork transitions.
- Strict IDs, request bounds, payload and SSZ lengths, versioned schemas, context digests including blob parameter changes, terminal errors and duplicate response checks. The caller chooses which methods to advertise and retire on its network.

In a sidecar range, headers at adjacent slots must link to the same chain. The reader and writer compare the second header's parent root with the first header's block root for [Deneb and Electra blobs](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/deneb/p2p-interface.md#blobsidecarsbyrange-v1) and [Fulu columns](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#datacolumnsidecarsbyrange-v1). A larger gap can hide an intervening block without blobs. The caller needs the block chain to check those links and to authenticate Gloas and later columns, which carry no signed header. By-root requests can name unrelated blocks.

## Reproduce

```sh
make -j4 test-reqresp
build/reqresp ../eth-cl-refs
```

The first command exercises synthetic chains through Izar and corrupts the stream, fork context, ancestry, requested identifiers and proof paths. It checks both sides of the Electra fork and a Fulu blob parameter change. The optional second command reads Lighthouse and Lodestar compatibility messages from `rattle/crates/reqresp/tests/messages.rs` at the revision in [references.tsv](../tools/references.tsv).

The [multistream-select adapter](../include/cl/multistream.hpp) negotiates these protocol strings on a bidirectional byte stream. The dialer can try an ordered list of methods. The responder selects from its own allowlist. See the [range interoperability test](RANGE-CLI.md#independent-libp2p-transport-check) for the Go peer comparison.

Run `make -j4 test-libp2p` for [incoming control tests](../tests/libp2p_control.cpp), including fragmented offers, simultaneous requests, incompatible Status messages and clock rollback. The [native loopback replay](LIBP2P.md#checked-replays) uses `tests/libp2p_replay.py --reciprocal` to require successful exchanges in both directions before the archive replies.

## Direct client fixtures

Run `build/reqresp --upstream ../eth-cl-refs` for a separate check against four client repositories. The [fixture adapter](../tests/reqresp_clients.inc) verifies the SHA-256 of each source file and checks the number of extracted cases. To prepare a smaller fixture directory for offline use, copy just the five inputs.

```sh
build/reqresp --upstream-files > build/reqresp-files.txt
rsync -a --files-from=build/reqresp-files.txt ../eth-cl-refs/ build/reqresp-fixtures/
build/reqresp --upstream build/reqresp-fixtures
```

The response tests cover 13 accepted cases and 34 expected rejections. They check every accepted prefix and the first failing chunk in both directions. Teku's zero-count envelope request fails earlier at request decoding.

| Pinned tests | Inputs and checks | Accepted | Rejected |
| --- | --- | ---: | ---: |
| [Lodestar](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/packages/beacon-node/test/unit/network/reqresp/collectSequentialBlocksInRange.test.ts) | Eight Phase 0 block sequences including gaps, empty responses, range boundaries, duplicates and reversed slots | 3 | 5 |
| [Teku envelopes](https://github.com/Consensys/teku/blob/92c457ef9cc8d7b69fe86fa72267c4504f981769/networking/eth2/src/test/java/tech/pegasys/teku/networking/eth2/rpc/beaconchain/methods/ExecutionPayloadEnvelopesByRangeListenerValidatingProxyTest.java) | Gloas slots, skipped payloads, range boundaries, repeated and decreasing slots, zero count | 1 | 5 |
| [Teku blobs](https://github.com/Consensys/teku/blob/92c457ef9cc8d7b69fe86fa72267c4504f981769/networking/eth2/src/test/java/tech/pegasys/teku/networking/eth2/rpc/beaconchain/methods/BlobSidecarsByRangeListenerValidatingProxyTest.java) | Mismatched parent at the next slot and a gap with an intervening blob-free block | 1 | 1 |
| [Prysm blobs](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/sync/rpc_send_request_test.go#L549-L760) | Range bounds, by-root identifiers and all nine `TestSeqBlobValid` sequences | 4 | 14 |
| [Prysm columns](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/sync/rpc_send_request_test.go#L1132-L1306) | Fulu range bounds, slot and index order, requested indices and [by-root identifiers](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/sync/rpc_send_request_test.go#L1550-L1617) | 4 | 9 |

[Lighthouse's request matrix](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/lighthouse_network/src/rpc/codec.rs#L2042-L2084) adds 15 request shapes across nine fork contexts from Phase 0 through Heze. The adapter extracts the constructor arguments, lays out the expected SSZ separately and checks request decoding, encoding and response limits. The matrix tests the codec independently of which methods a node advertises at each fork.

These checks reuse the upstream test parameters and expected outcomes. The adapter supplies deterministic SSZ objects in place of client-specific mocks and random factories. It links Lodestar's blocks and derives Prysm's root labels from headers with valid Merkle inclusion branches. The tests exercise message handling only. They do not run upstream language runtimes, authenticate proposer signatures, verify KZG proofs or establish that a peer returned all available history.
