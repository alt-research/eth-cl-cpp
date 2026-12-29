# Local range sync with an execution client

`range-sync` runs the [range client](RANGE-SYNC.md) against a [verified archive responder](ARCHIVE-REQ.md) over Unix stream sockets on Linux and macOS. Optional Engine API calls use the same authenticated client as `beacon`. The archive peer runs locally. There is no public peer discovery or libp2p connection in this command.

## Run a capture

Build the CLI and create the example archive from the [archive guide](ARCHIVE.md). With the single Gloas range from slots 1 through 39, run

```sh
make -j4 build/beacon build/range-sync
data=../eth-cl-refs/devnet
build/range-sync --config "$data/config.yaml" \
  --state-root 0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778 \
  --target-slot 39 \
  --target-root 0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e \
  --target-state-root 0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed \
  --out build/received.ssz --archive-dir build/received-archive \
  "$data/states/start.ssz" build/gloas-archive/ranges/*
cmp build/received.ssz "$data/states/before.ssz"
```

Provide independently trusted roots and a target slot containing a block. Supply the starting state followed by one or more contiguous published range directories in forward order. Select only one branch if ranges overlap. Keep output paths separate from the source archive. Both persistence options are optional.

The peer replays the archive before serving. The client independently loads the same anchor, requests blocks and envelopes, verifies signed transitions and checks both final roots. Reported exchanges count completed request streams. Peak buffered bytes count the client's staged SSZ data.

## Transport and limits

Each negotiated method gets a fresh `AF_UNIX`, `SOCK_STREAM` pair. The protocol ID is selected in process. The requester sends SSZ-snappy bytes and half-closes its write side. The responder streams ordinary req/resp chunks and closes its endpoint. Reads handle fragmentation and coalescing using the response code, fork context, varint and Snappy frame lengths. The codec validates the decoded payload and its request association.

The two endpoints use nonblocking I/O and share an absolute per-exchange deadline. `--timeout-ms` defaults to 30000 and accepts 1 through 300000. This bounds socket I/O. Archive opening, local verification and Engine calls have separate lifetimes. Request data is capped at 64 KiB and response buffers are bounded by the network payload limit plus framing overhead. Use `--slots-per-request`, `--max-buffered-bytes` and `--max-gap` to tune the client limits.

## Execution validation

Supply `--execution-endpoint URL` and `--execution-jwt-secret FILE` together to submit payloads. An explicit `--bogota-time SEC` requires the Bogota API at and after that timestamp. There is no retry with an older method on rejection. Omitting the activation uses the same network and capability checks as `beacon`.

Add `--update-forkchoice` to update execution labels after the checked sync. A verified terminal ePBS envelope can enter the execution database while its canonical inclusion remains undecided. The latest confirmed execution head requires a checked child. Engine, archive and checkpoint persistence have separate crash boundaries.

## Orb integration

Use a cached Orb prefix and a compatible `eth-cpp` executable. The test creates a temporary archive, loopback Engine endpoint, JWT file and disposable execution database.

```sh
python3 -B tests/range_engine.py build/beacon build/range-sync build/eth-cpp-orb-local \
  --cache ../eth-cl-refs/orb-devnet-1 --jobs 3
```

The test checks rejected arguments and a mismatched target, verifies the slot-192 checkpoint and all 177 blocks and 176 envelopes, restarts the execution client, then compares canonical execution blocks 1 through 175 against their expected commitments. The terminal payload at height 176 awaits a child. Safe and finalized are both height 117. The runner prints whether the disposable client advertised Bogota V6 or used the original Amsterdam V5 test profile.
