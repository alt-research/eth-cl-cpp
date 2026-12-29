# Light client requests from verified archives

[`LightResponder`](../include/cl/light_req.hpp) serves a selected historical branch through the four light client protocols in [the request and response codec](REQRESP.md). The [checkpoint REST server](REST.md#historical-light-client-data) uses the same collection with `--archive-light`. The C++ library accepts negotiated methods and complete request bytes. It opens no sockets and performs no peer discovery.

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

Unavailable single objects produce `ResourceUnavailable` (code 3). An empty range produces no chunks. Zero counts, overflowing ranges, malformed frames and unsupported methods raise errors. Bootstrap contexts follow the block fork. Update contexts follow the attested fork even when the signature came from a later fork.

## Verification and limits

The terminal block must be from Altair through Heze. Izar has no sync committee. Collection starts at a reconstructible, authenticated genesis block or the first replayed block with a sync committee. Retained bootstraps cover that starting point, selected finalized epoch boundaries and the verified tip. Missed boundary slots use the preceding selected block. If the branch advances finality to a block before the first available body, the collection waits for a later available finalized block. If replay ends first, `available()` is false.

Archive verification checks the initial state, signed block transitions, sync aggregates, parent links, envelopes and selected tip before returning either responder. The light client store verifies the retained bootstrap proofs and each best update. Each period starts from its own verified committee because sparse participation may leave the previous period unable to authenticate the next committee. The finality branch is checked against the attested state root. The immutable results stay in memory, independent of later archive file changes. Requesting a block or envelope still checks the file digest.

The supplied branch defines the historical view. Replay does not establish live fork choice, data availability or execution validity. A receiver must still verify its own trusted root, proofs and signatures.

## Offline tests

```sh
make -j4 build/light-req-test
build/light-req-test ../eth-cl-refs/vectors/tests/minimal ../eth-cl-refs/devnet
```

The test follows the final selected branch from each upstream `light_client/data_collection` fixture from Altair through Fulu. It decodes framed responses and checks 54 bootstraps, 12 period updates and 12 latest updates byte for byte against the original SSZ. A second replay through Gloas checks the Fulu context for slot 15 signed at slot 16. Negative tests include disabled signature checks, incorrect anchors and heads, corrupt archive files, invalid committee proofs and signatures, no participation, malformed frames and interrupted output.
