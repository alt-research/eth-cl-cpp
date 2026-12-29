# Orbit devnet 1 replay

On December 29, 2026, the two C++ clients agreed on **all 176 execution payloads** in the finalized prefix through beacon slot 192. The consensus client checked the signed chain from genesis. The execution client ran the transactions from its own genesis allocation. Each client used the corresponding published ethPandaOps data.

## Authenticated execution replay

The C++ client pair passed on the Apple Silicon Mac and the Linux x86-64 development VM. The VM used [eth-cpp at 442fe25](https://github.com/jiayaoqijia/eth-cpp/tree/442fe2544b7eeb82bfc03a1a47f07df913a71bf5) built with `-DBOGOTA=ON`. Its `serve --orbit` mode handles this genesis. Use a disposable database as in [the runner](../tests/orbit_engine.py).

```sh
python3 tests/orbit_engine.py build/beacon ../eth-c++/build/eth-cpp --jobs 6
python3 tests/orbit_engine.py build/beacon ../eth-c++/build/eth-cpp --jobs 6 --offline
```

All 176 `engine_newPayloadV5` calls received VALID and the expected hash. After `engine_forkchoiceUpdatedV4`, latest was execution height 176 and safe and finalized were 117. The finalized epoch-4 block at beacon slot 128 commits to its bid's parent hash. The runner checked the labels again after restarting eth-cpp and verified every canonical execution block against the CL trace. This measures interoperability on the pinned prefix. Live peer sync, later Engine versions and the full Bogota draft are outside the test.

## Independent replay

Build this repository and [eth-cpp at 330108f](https://github.com/jiayaoqijia/eth-cpp/tree/330108f8ceb96b09094b6ac0c923bea8e18b43d9). The second argument is the execution repo containing `build/eth-cpp` and `tools/orbit.py`.

```sh
python3 tests/orbit.py build/beacon ../eth-c++ --jobs 6
python3 tests/orbit.py build/beacon ../eth-c++ --jobs 6 --offline
```

The [runner](../tests/orbit.py) uses `build/orb-devnet-1` by default. Both commands accept `--cache DIR`. The online run requires a finalized, canonical, non-optimistic [slot 192 header](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/192). It downloads missing inputs, verifies the [config](https://config.orb-devnet-1.ethpandaops.io/cl/config.yaml) and [genesis state](https://config.orb-devnet-1.ethpandaops.io/cl/genesis.ssz) by SHA-256, and checks the [execution RPC](https://rpc.orb-devnet-1.ethpandaops.io/) identity and finalized height. Offline runs use the pinned commitments and cached inputs. A retired public devnet may require an existing cache.

## What matched

| Check | Result |
| --- | --- |
| Network | Chain ID 708091751, 45,216 validators, Izar and Bogota from genesis |
| Beacon chain | 177 signed blocks, 15 skipped slots, 176 signed execution envelopes |
| Beacon state at slot 192 | Finalized epoch 4, identical bytes on macOS ARM64, Linux x86-64 and the [Rattle reference](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05) |
| Execution | Genesis and heights 1–176, 18,281 transactions, 3,204,626,788 gas |
| Transaction types | 17,055 dynamic-fee and 1,226 blob transactions, no withdrawals |
| Per-payload checks | Slot, height, block hash, parent hash, execution state root, transaction count and gas used |
| Restart | Reloading the checkpoint at slot 96 yielded the same slot-192 bytes |
| Rejection checks | Damaged block signature, envelope signature, RANDAO reveal and signed message offset all failed and preserved the prior checkpoint |

Slot 133 had a block but no included payload. The next beacon block at slot 134 referenced the slot-133 beacon block and the execution payload from slot 130. The verifier used the child bid to resolve this before advancing. A missing required envelope fails the run.

| Commitment | Value |
| --- | --- |
| Genesis beacon state | `0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8` |
| Slot 192 block | `0x654a056134943ff08e0db93963264821bba8a360a024a047e9c9683e29856fc8` |
| Slot 192 state | `0x560a723151d0abe59e2b644c7d69a1807dbb1e49a186062fed63773e4b24615e` |
| SHA-256 of the slot-192 SSZ file | `d61035ebcd2e680825d88af9786d353a1d3286b5b44e468917d510749590739e` |
| Execution height 176 | `0x79fe1508d74ab1f45c0c2d043fa2f853633bf2743815cd95ab8aa38ad6e8dde7` |
| SHA-256 of concatenated binary execution hashes 0–176 | `32dfb6fc1acfca35d683dd2452e5d527bef11d4f8ca734b054d4552de92ef96c` |

## Separate checks

`python3 tests/engine_peer.py build/beacon ../eth-c++` starts a disposable execution server on its bundled chain 31337. The consensus client authenticated, received `engine_newPayloadV1` through `V5` in the capability list, and received HTTP 401 when given a wrong key. This check sends no Orbit payloads.

The [timing samples](results/orbit-arm.jsonl) compare the C++ and Rattle consensus programs on one Apple M3 Pro. Five alternating pairs with six threads took median times of 0.748 and 1.390 seconds respectively. All ten output hashes agreed. These timings include reading the capture, checking blocks and envelopes, and saving the state. Network download and execution replay were outside the measurement. The result applies to this capture and hardware. [Other chains](RESULTS.md) showed different performance.
