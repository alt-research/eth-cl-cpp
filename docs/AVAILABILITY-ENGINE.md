# Recovering data columns with a local eth-cpp pool

Run this integration test from the repository root with a Bogota-capable eth-cpp executable and the pinned public blob fixture. Both execution clients start on loopback with separate temporary chain-31337 databases and temporary Engine authentication. The test takes no RPC URL or validator credentials.

```sh
make -j3 test-availability-engine \
  AVAILABILITY_EXECUTION=build/eth-cpp-orb-local \
  AVAILABILITY_FIXTURE=../eth-c++/tests/blob.json
```

The [runner](../tests/availability_engine.py) verifies the fixture SHA-256 and the public pre-signed transaction wrapper using [build_blob.py](../tests/build_blob.py). One instance receives that transaction in its disposable pool. The other stays at genesis with an empty pool. The [C++ test](../tests/availability_engine.cpp) builds a slot-2 execution payload and checks its acceptance through the local Engine. The runner checks its transaction bytes and a digest of the blob, commitment, 128 proofs and versioned hash against the fixture. Neither instance selects the candidate as its head.

The test creates an unsigned Izar beacon block carrying the execution bid. It checks the SSZ root and bid against the built payload with `build_columns`. The test serves only parity columns 64 through 127 via the C++ column responder and in-memory Req/Resp streams. Every successful [recovery](AVAILABILITY.md) must reproduce the original blob bytes and all 128 sidecars, including their proofs and order.

| Input | Real Engine lookup | Local cells | Peer columns |
| --- | --- | ---: | ---: |
| One-blob candidate, populated pool | V2, automatic V3 and V4 | 128 | 0 |
| Same candidate, empty pool | V2, automatic V3 and V4 | 0 | 64 |
| Synthetic two-row block, populated pool | V2 | 0 | 64 |
| Same synthetic block | Automatic V3 and V4 | 128 | 64 |

The two-row case places a missing commitment first and the public commitment second. The test derives the missing blob locally by swapping the first two field elements of the fixture. Only its versioned hash reaches the Engine for lookup. V2 returns a top-level null while V3 and V4 retain the second row. Both the empty and partially populated V4 cases must fail with just 63 peer columns.

The execution candidate and Engine responses are real. The test supplies synthetic consensus context and has no beacon signature or state transition. The two-row case has no matching execution payload. The peer streams stay in process. The [signed fixture suite](AVAILABILITY.md) covers authenticated consensus blocks separately.
