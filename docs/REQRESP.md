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

## Coverage

- Status v1 and v2, Ping, Goodbye and Metadata v1 through v4. Metadata requests have no body.
- BeaconBlocksByRange and BeaconBlocksByRoot v1 and v2, and BeaconBlocksByHead v1. V1 block responses carry Phase 0 data. V2 ranges enforce ascending slots and consecutive parent roots, allowing skipped slots. By-head walks start at the requested root and follow parents backwards.
- Blobs, columns and execution payload envelopes by range and by root. The component verifies the dimensions, requested identifiers, order and inclusion proofs where available. Gloas column commitments must come from the corresponding block. Count and ordering checks cannot establish that a peer returned all available data.
- Light bootstrap, updates by range, finality and optimistic updates. Range updates are indexed by the attested period. Contexts follow the attested header even across fork transitions.
- Strict IDs, request bounds, payload and SSZ lengths, versioned schemas, context digests including blob parameter changes, terminal errors and duplicate response checks. The caller chooses which methods to advertise and retire on its network.

## Reproduce

```sh
make -j4 test-reqresp
build/reqresp ../eth-cl-refs
```

The optional reference directory must contain the pinned `rattle` checkout listed in [references.tsv](../tools/references.tsv). The second command reads Lighthouse and Lodestar compatibility messages from its `crates/reqresp/tests/messages.rs`. Other tests exercise synthetic chains through Izar and corrupt the stream, fork context, ancestry, requested identifiers and proof paths. The implementation follows the pinned consensus-specs p2p-interface documents and light-client networking rules, with the Rattle protocol and limit tables as additional references.

The [multistream-select adapter](../include/cl/multistream.hpp) negotiates these protocol strings on a bidirectional byte stream. The dialer can try an ordered list of methods. The responder selects from its own allowlist. See the [range interoperability test](RANGE-CLI.md#independent-libp2p-transport-check) for the Go peer comparison.
