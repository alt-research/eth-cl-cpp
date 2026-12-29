# Verification and timings

Measurements taken on December 29, 2026. The work measured here is state transition and signed block replay from an existing checkpoint. No timing measures peer sync, disk database compaction, validator production or a live execution client.

## Replay timing

Each pair starts two new processes in alternating order. Both clients use the same thread count, config, starting state and ordered signed blocks. The timer includes input, initial cache construction, signature and state-root checks, serialization and writing a post-state. It excludes hashing that output for comparison. The harness rejects any post-state digest mismatch. Relative throughput is reference time divided by C++ time for the same number of blocks.

| Network and blocks | Machine | Threads | Pairs | C++ median | eth-cl-rattle median | Relative throughput |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [Mainnet, 33](results/mainnet-arm.jsonl) | M3 Pro | 6 | 3 | 6.537 s | 5.234 s | 0.80× |
| [Hegota devnet 0, 972](results/hegota-arm.jsonl) | M3 Pro | 6 | 5 | 3.600 s | 5.487 s | 1.52× |
| [Orbit devnet 1, 177](results/orbit-arm.jsonl) | M3 Pro | 6 | 5 | 0.748 s | 1.390 s | 1.86× |
| [Hoodi, 403](results/release-hoodi.jsonl) | Xeon VM | 24 | 3 | 53.387 s | 45.182 s | 0.85× |
| [Sepolia, 423](results/release-sepolia.jsonl) | Xeon VM | 24 | 3 | 8.505 s | 9.688 s | 1.14× |
| [Hoodi, first 48](results/short-hoodi.jsonl) | Xeon VM | 12 | 3 | 26.191 s | 26.397 s | 1.01× |
| [Sepolia, first 48](results/short-sepolia.jsonl) | Xeon VM | 12 | 3 | 1.248 s | 1.047 s | 0.84× |

The Mac used Apple Silicon and macOS ARM64. The reference was a Cargo release build of [eth-cl-rattle 32df904](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05) with the upstream revision unchanged for mainnet. The Hegota build applied its two upstream devnet patches. The Hegota run checks signed envelopes and execution hashes. All ten output files matched the independently saved checkpoint digest. The profile is specific to that devnet.

On the 33-block mainnet run, sampling showed most CPU time in first-use public key decoding and subgroup checks. This implementation checks each key individually through blst. The reference also has a batch path in `crates/bls/src/signatures.rs`. An experiment distributing small groups of keys dynamically saved about 0.2 seconds in two local runs. The release keeps the simpler partitioning and individual key checks. The mainnet and Hegota timings use C++ commit `700d56e`. The later [Orbit run](ORBIT.md) includes Izar signature checks and 176 envelopes. The timing excludes the separate execution replay.

The shared Linux machine reported 32 vCPUs, Intel Xeon at 2.20 GHz and GCC 13.3. The Linux reference binary identified itself as eth-cl-rattle v0.5.3. The Linux measurements used the transition build from the initial port before the envelope hash verifier landed. Both programs processed Gloas blocks without separate envelopes. Other workloads were active. C++ Hoodi runs ranged from 41.7 to 73.1 seconds. That spread precludes a reliable ranking from this sample. The Mac and VM workloads are different and should be compared only within a row.

The JSON Lines files record the machine platform, binary digests, input anchor digest, block range, timing of every process and output digest. No other client has been timed under this protocol.

### Repeat a comparison

```sh
python3 tools/compare.py --runs 3 --threads 24 build/beacon "$RATTLE" \
  config.yaml start.ssz blocks/*.ssz
```

For Hegota, build the reference from a separate checkout of the pinned revision. Apply `devnet/heze-1.7.0.patch` and `devnet/heze-beta6.patch` in that order, then run `cargo build --locked --release -p beacon`. The C++ profile is built in.

```sh
python3 tools/compare.py --runs 5 --threads 6 --hegota-devnet-0 \
  --payload-dir envelopes --expected expected.ssz build/beacon "$RATTLE" \
  config.yaml start.ssz blocks/*.ssz
```

## Captured chains

| Capture | Slot range | Blocks | Signed envelopes checked | Verification |
| --- | --- | ---: | ---: | --- |
| Mainnet | 15,976,032–15,976,065 | 33 | Included in blocks | Pinned start, final state and block roots, execution hashes |
| Hegota devnet 0 | 60,064–61,088 | 972 | 969 | Exact saved SSZ and block root |
| Hoodi | 4,627,200–4,627,629 | 403 | 0 | Exact saved SSZ |
| Hoodi, separate branch capture | 4,637,632–4,637,823 | 177 | 177 | Stored target block root and execution hashes |
| Sepolia | 11,833,824–11,834,279 | 423 | 0 | Exact saved SSZ |
| [Orbit devnet 1](ORBIT.md) | 0–192 | 177 | 176 | Finalized public header, byte-identical reference state and all 176 eth-cpp execution hashes |
| Fulu to Gloas devnet | 0–39 | 39 | 24 | Exact saved SSZ, loopback Beacon and mock Engine responses |

The mainnet run started from a 341,337,317-byte [Sigma Prime checkpoint](https://mainnet.checkpoint.sigp.io) with 2,428,004 validators. The start state root was pinned to [PublicNode slot 15,976,032](https://ethereum-beacon-api.publicnode.com/eth/v1/beacon/headers/15976032). Blocks 15,976,033 through 15,976,065 came from that Beacon API. Both roots agreed with its [ending header](https://ethereum-beacon-api.publicnode.com/eth/v1/beacon/headers/15976065). A separate `follow` invocation reached the [source-finalized slot 15,976,064](https://ethereum-beacon-api.publicnode.com/eth/v1/beacon/headers/15976064) over HTTPS. Reloading its saved state and applying block 15,976,065 produced byte-identical SSZ to the uninterrupted replay. These checks used public data with no local execution engine. The endpoints advance and may prune old data.

| Mainnet value | Root |
| --- | --- |
| Initial state | `0xb1a31a6ceb11dad12b2097b5c1be68f6134c8546b6da7a3c090bd0d5da1905af` |
| Follower block at slot 15,976,064 | `0x8f1b3ee1d6a7311e7a973980cf1129b16feabf412719e352fd8a2803728b43a0` |
| Final block at slot 15,976,065 | `0xb877eab56c50c92437c91f8bd9912697b985223a2699038ba6da86dff06b5689` |
| Final state | `0x4080d54d1c2da185ea1937a883a26d38b957f77e32a3d640700c41c2d37d4da6` |

Hegota ends at block `0x580a31733331457abd8569c7faad1aa25bd2ae8996fe7033efa238fe85d85891`. The 177-block Hoodi run ends at `0xbe846eb92645a9320044516bda44a9e279b091fd89875d25ada5004b36915475`. Both runs verified locally derived execution block hashes. External snapshots are excluded from Git.

## Consensus-only differential checks

The mainnet-preset synthetic fixture from [eth-cl-rattle tests/speed](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05/tests/speed) uses one million validators. Saved outputs from Lighthouse, Nimbus and Teku were compared with the C++ output byte for byte. All nine comparisons matched. These are consensus-layer checks with mock execution. The generator sets a synthetic payload hash in `tests/speed/src/chain.rs`. The beacon node rejects both blocks when it recomputes the execution hash. The test executable has no option to save a checkpoint.

```sh
make build/differential
build/differential fulu before_epoch.ssz +1 lh_epoch.ssz teku_epoch.ssz nimbus_epoch.ssz
build/differential fulu state_before.ssz block.ssz lh_post.ssz teku_post.ssz nimbus_post.ssz
build/differential fulu state_before.ssz block_partial.ssz \
  lh_post_partial.ssz teku_post_partial.ssz nimbus_post_partial.ssz
```

## Official cases

Both machines passed all 79,589 selected [v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3) fixtures. The Orbit replay, restart, malformed input checks and authenticated loopback tests passed with macOS AddressSanitizer and UndefinedBehaviorSanitizer. In the earlier build the standalone tests, 520 representative official cases, the loopback tests and the 972-block Hegota replay also passed a macOS AddressSanitizer and UndefinedBehaviorSanitizer build of the C++ code. The separately built native dependency libraries are outside that instrumentation.

| Fork | Minimal | Mainnet |
| --- | ---: | ---: |
| Phase0 | 3,946 | 740 |
| Altair | 5,111 | 596 |
| Bellatrix | 5,640 | 650 |
| Capella | 6,092 | 747 |
| Deneb | 6,369 | 785 |
| Electra | 7,577 | 1,009 |
| Fulu | 8,148 | 989 |
| Gloas | 9,967 | 1,263 |
| Heze | 10,170 | 1,348 |
| Izar | 7,381 | 1,061 |
