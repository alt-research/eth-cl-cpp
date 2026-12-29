# Answering requests from archived blocks

`ArchiveResponder` serves one explicitly selected branch from the [SSZ archive](ARCHIVE.md) through the [request and response codecs](REQRESP.md). It accepts a negotiated protocol and one complete SSZ-snappy request. It emits one response chunk at a time. The standalone responder consumes an already selected method. The [range CLI](RANGE-CLI.md) adds multistream-select negotiation and separate process support.

## Use the CLI

Build `make -j4 build/archive-req`. For the Gloas example in the archive guide, select the range through slot 39 and supply a binary request on standard input.

```sh
build/archive-req --config ../eth-cl-refs/devnet/config.yaml \
  --state-root 0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778 \
  --head-root 0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e \
  --method /eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy \
  ../eth-cl-refs/devnet/states/start.ssz build/gloas-archive/ranges/* \
  <request.bin >response.bin
```

Use independently trusted state and head roots. Pass published range directories in forward order, each extending the preceding range. Select a single contiguous branch if the archive contains overlapping ranges. The process opens one branch per invocation. Standard input is limited to 64 KiB and must end after one framed request. Standard output contains only wire bytes. Discard the response on a nonzero exit.

## Serving repeated requests

The C++ API reuses the checked branch across requests. Supply the fork returned by `load_state` with its decoded state. The responder derives request limits from the [negotiation clock](RANGE-CLI.md#historical-status-exchange), which defaults to the selected head slot. The final constructor argument can supply an absolute slot at or after the head. Context digests follow each object's epoch and the anchor's genesis validators root.

```cpp
auto state = cl::load_state(spec, cl::read_file(checkpoint));
cl::ArchiveResponder branch(spec, std::move(state), trusted_state, selected_head, ranges);
branch.respond(cl::rpc::protocol(protocol_id), incoming, [&](cl::View chunk) {
    write_all(chunk);
});
```

The callback must consume or copy each chunk before returning. Abort the stream on an exception. Opening the branch replays signed blocks, verifies state and parent roots, checks signed envelopes and execution block hashes, and checks manifest links and range boundaries. The replay does not execute transactions or establish fork choice or data availability. Keep archive storage under trusted local control. The in-memory index stores file paths and SHA-256 digests per object. Each requested file is bounded and checked against its verified digest before encoding.

| Protocol | Reply policy |
| --- | --- |
| Status v1 and v2 | [Checked historical tip](RANGE-CLI.md#historical-status-exchange), finality and simulated fork digest |
| BeaconBlocksByRange v2 | Ascending blocks on the selected branch, omitting missed slots |
| BeaconBlocksByRoot v2 | Available blocks in request order, omitting unknown and repeated roots |
| BeaconBlocksByHead v1 | Requested block followed by its parents in descending slot order |
| ExecutionPayloadEnvelopesByRange v1 | Only payloads selected by the next verified block, including recovered anchor envelopes |
| ExecutionPayloadEnvelopesByRoot v1 | Available verified envelopes keyed by beacon block root, including the terminal envelope when present |

The deprecated v1 versions of BeaconBlocksByRange and BeaconBlocksByRoot serve Phase 0 data only. Range requests for history before the checkpoint return `ResourceUnavailable`. A checkpoint supplies no signed block for its own slot. Its recovered envelope can be served if present. The archive records no fork-choice proof of a full head, so range replies exclude the head envelope. Corrupt files, malformed requests, unsupported methods and conflicting range metadata raise errors.

## Backfill from a known block

For [BeaconBlocksByHead v1](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#beaconblocksbyhead-v1), select `/eth2/beacon_chain/req/beacon_blocks_by_head/1/ssz_snappy`. Request any block root on the selected branch and a count from 1 through `MAX_REQUEST_BLOCKS_DENEB`. Each block has its own fork context, including [Izar](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/p2p-interface.md#beaconblocksbyhead-v1). Missed slots consume no count. For example, the Orb request for five blocks from slot 135 returns slots 135, 134, 133, 130 and 129.

The selected tip supplies the current epoch for this historical replay. The walk stops before the unsigned checkpoint or the first block older than the required history window. The window uses `compute_min_epochs_for_block_requests` with the [Gloas change](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/p2p-interface.md#modified-compute_min_epochs_for_block_requests) from Gloas onward. Requests starting at the checkpoint, at an unknown root or outside that window return zero chunks.

## Offline tests

```sh
make -j4 build/archive-req-test
build/archive-req-test ../eth-cl-refs/devnet ../eth-cl-refs/orb-devnet-1
```

The optional Orb cache adds missed slots, a skipped bid and a delayed envelope recovered in a second range. The Gloas capture exercises a fork boundary, reordered and repeated roots, corrupted files before and after opening the archive, invalid manifests, request bounds, and unavailable history.
