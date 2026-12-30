# Light client requests from verified archives

[`LightResponder`](../include/cl/light_req.hpp) serves a selected historical branch through the four light client protocols in [the request and response codec](REQRESP.md). The [checkpoint REST server](REST.md#historical-light-client-data) uses the same collection with `--archive-light`. The C++ library accepts negotiated methods and complete request bytes. It opens no sockets and performs no peer discovery.

## Sync over negotiated streams

The [C++ requester](../src/light_sync.cpp) supports the four [light client request protocols](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/altair/light-client/p2p-interface.md) over [native libp2p](LIBP2P.md) or a Unix stream socket. For TCP use `--peer-enr "$ENR" --genesis-block-root "$GENESIS_BLOCK_ROOT"` in place of `--stream-socket "$SOCKET"`. The light client advertises the network's genesis block at slot zero in the initial Status. The genesis validators root and the trusted bootstrap block root remain separate inputs. The socket form needs a separate [archive process](RANGE-CLI.md#historical-light-client-and-descending-block-requests) or transport bridge listening on the supplied path.

```sh
make -j4 build/light
build/light --stream-socket "$SOCKET" --timeout-ms 10000 config.yaml \
  "$GENESIS_VALIDATORS_ROOT" "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT"
```

Use an independently trusted beacon **block** root and a current slot from a trusted clock. The client requests that bootstrap, then up to 128 consecutive periods per request through the current period. A short prefix resumes at the first missing period. Sync fails if no provider supplies that period. The client then requests finality and optimistic updates. Supply [explicit actions](LIGHT-JSON.md#sync-from-a-beacon-api) after the current slot to select a different sequence. An explicit range requires the exact count. Use `bootstrap` alone to stop after checking the anchor.

Each request opens a fresh stream on one authenticated TCP connection or opens a new Unix socket. It negotiates one multistream-select protocol, writes the request and closes the write half. Finality and optimistic requests have empty bodies. The deadline covers connection, negotiation and all response chunks for one request. The default is 30,000 ms and the allowed range is 1–300,000 ms. With one peer, a peer error, invalid context, truncated frame, failed proof or bad signature terminates the run without printing either head.

The client uses the fork and blob parameters at the attested slot to verify the response context. It checks the trusted root, sync committees, finality branches and signatures in the same store as the HTTP reader. Izar has no sync committees and fails before opening a socket. The operator supplies the peer and trust anchor. Full state downloads require the HTTP interface.

### Additional light client peers

Supply up to seven additional sockets with repeated `--light-peer PATH` flags. Each path must differ from the primary and from the other paths after absolute path normalization. All providers use the same configuration, trusted block root and current slot.

```sh
build/light --stream-socket "$SOCKET" --light-peer "$HISTORY" --light-peer "$BACKUP" \
  --timeout-ms 5000 --max-bytes 33554432 config.yaml \
  "$GENESIS_VALIDATORS_ROOT" "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT"
```

The bootstrap, each new period window, finality and optimistic requests start on the primary. On failed negotiation, timeout, empty response, interrupted frame or peer error, the next provider receives the same request. A clean short range commits its verified prefix. The next provider receives just the remaining periods up to the original window end. Providers rotate in command-line order, wrapping to the primary. Each gets one attempt per missing period or single-object request. With eight sockets at the default timeout, one missing period can take up to four minutes of socket I/O. An unfilled range fails even when some periods were verified.

Framing errors detected before a complete chunk reaches the decoder, including invalid Snappy chunk lengths, follow the interrupted-stream retry rules. Complete objects must pass the method, fork context, period, root, proof and signature checks. A validation failure ends the run immediately, including when an interruption follows a complete invalid object. An interrupted response cannot advance the store. The client prints both heads only after the entire plan succeeds.

With fallback enabled, the run has a shared limit of 64 MiB of uncompressed SSZ. Every complete success chunk counts, including verified prefixes of discarded replies. The limit excludes framing and partial chunks, which remain subject to the per-frame limit and exchange deadline. Use `--max-bytes N` to lower the limit or to set one for a single socket. The accepted range is 1–67,108,864 bytes. With no additional sockets or byte limit the original per-message bounds apply.

## Open once and reuse

Supply a network configuration, an initial state with its independently trusted state root, an independently selected terminal block root and contiguous [archive range directories](ARCHIVE.md) in forward order. Use the fork set by `load_state`. Keep signature checks enabled.

```cpp
#include "cl/light_req.hpp"
#include "cl/node.hpp"

auto state = cl::load_state(spec, cl::read_file(checkpoint));
auto [blocks, light] = cl::LightResponder::open(
    spec, std::move(state), trusted_state, selected_head, ranges);

light.respond(cl::rpc::protocol(protocol_id), incoming, [&](cl::View chunk) {
    write_all(chunk);
});
```

Use `blocks.respond` for [block, envelope and status requests](ARCHIVE-REQ.md). The two responders share a single verified replay. The callback must consume or copy each SSZ-snappy response chunk before returning. An exception aborts the stream. A new request uses a fresh response validator.

| Method under `/eth2/beacon_chain/req/` | Input | Response |
| --- | --- | --- |
| `light_client_bootstrap/1/ssz_snappy` | Block root | Bootstrap at a retained root |
| `light_client_updates_by_range/1/ssz_snappy` | Start period and positive count | Earliest available period in the requested window, then consecutive updates through the first gap or 128 results |
| `light_client_finality_update/1/ssz_snappy` | Empty | Latest participating aggregate with a verified finality branch |
| `light_client_optimistic_update/1/ssz_snappy` | Empty | Latest participating aggregate and attested header |

Unavailable single objects produce `ResourceUnavailable` (code 3). An empty range produces no chunks. The [archive listener](RANGE-CLI.md#transport-and-limits) returns `InvalidRequest` (code 1) for zero counts, overflowing ranges and malformed frames. It declines unsupported methods during negotiation. Bootstrap contexts follow the block fork. Update contexts follow the attested fork even when the signature came from a later fork.

## Verification and limits

The terminal block must be from Altair through Heze. Izar has no sync committee. Collection starts at a reconstructible, authenticated genesis block or the first replayed block with a sync committee. Retained bootstraps cover that starting point, selected finalized epoch boundaries and the verified tip. Missed boundary slots use the preceding selected block. If the branch advances finality to a block before the first available body, the collection waits for a later available finalized block. If replay ends first, `available()` is false.

Archive verification checks the initial state, signed block transitions, sync aggregates, parent links, envelopes and selected tip before returning either responder. The light client store verifies the retained bootstrap proofs and each best update. Each period starts from its own verified committee because sparse participation may leave the previous period unable to authenticate the next committee. The finality branch is checked against the attested state root. The immutable results stay in memory, independent of later archive file changes. Requesting a block or envelope still checks the file digest.

The supplied branch defines the historical view. Replay does not establish live fork choice, data availability or execution validity. A receiver must still verify its own trusted root, proofs and signatures.

## Offline tests

```sh
make -j4 build/beacon build/range-sync build/light-req-test test-light-stream
build/light-req-test ../eth-cl-refs/vectors/tests/minimal ../eth-cl-refs/devnet
python3 -B tests/range_light.py build ../eth-cl-refs/devnet ../eth-cl-refs/vectors/tests/minimal
```

The [Ethrex Sepolia stream test](../tests/ethrex_stream.py) checks the exact negotiation and request bytes on a separate Python peer. It verifies six successful sequences and 35 rejections including a stalled response, a short explicit range, wrong fork contexts and altered signatures. The [archive integration test](RANGE-CLI.md#historical-light-client-and-descending-block-requests) also compares both heads with replay and runs the four methods through an optional loopback libp2p bridge.

The [socket tests](../tests/range_light.py) replay two signed periods from the minimal Fulu `light_client/sync` fixture across multiple providers. They compare the resulting finalized and optimistic heads at slots 72 and 88 with the official checks. A separate sparse `light_client/data_collection` replay rejects a switch to a committee the client could not authenticate. The tests check exact requests after short, interrupted and unavailable responses, budget exhaustion, altered signatures and a Fulu header signed at the Gloas boundary.

The native responder test follows the final selected branch from each upstream `light_client/data_collection` fixture from Altair through Fulu. It decodes framed responses and checks 54 bootstraps, 12 period updates and 12 latest updates byte for byte against the original SSZ. A second replay through Gloas checks the Fulu context for slot 15 signed at slot 16. Negative tests include disabled signature checks, incorrect anchors and heads, corrupt archive files, invalid committee proofs and signatures, no participation, malformed frames and interrupted output.

### Check both directions with Prysm

```sh
make -j4 build/beacon build/range-sync build/light build/prysm-light
python3 -B tests/range_light.py build ../eth-cl-refs/devnet \
  ../eth-cl-refs/vectors/tests/minimal --prysm build/prysm-light
```

The [test peer](../tests/prysm_light.go) imports the pinned [Prysm SSZ network encoder](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/p2p/encoder/ssz.go), request types and generated message codecs. It uses the minimal preset and the Go version specified by Prysm's module, 1.26.10 in this checkout. Override `PRYSM` to select the checkout. Its dependency graph and Go toolchain must be available locally or downloadable.

Prysm requests one bootstrap, two period updates and the two latest updates from the C++ archive. It verifies the bootstrap header root, five response contexts, exact SSZ round trips and stream termination. The driver checks five digests against the official Fulu collection. In reverse, a test socket serves Prysm-encoded frames including compressed chunks to the C++ requester. A bootstrap at slot 72 requires only the second period. The verified finalized and optimistic heads must match full replay at slots 72 and 88. This exercises Prysm's encoding code. It does not run the Prysm beacon node or its fork choice.
