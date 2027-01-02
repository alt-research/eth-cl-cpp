# Replaying 250 signed mainnet blocks

On January 2, 2027, eth-cl-cpp finished this offline replay fastest and
used the least peak resident memory. **Rattle used less CPU time.** In
their four alternating pairs, C++ achieved 1.48× Rattle's throughput and
used 41% less peak memory, at the cost of 38% more CPU time.

## Full post-state comparisons

Every command rejected a substituted proposer signature before timing.
All rows below produced the same final SSZ bytes. Each client link leads
to the raw observations. For repeated runs each metric is the median,
including all six C++ observations from both paired comparisons.

| Client | Runs | Elapsed (s) | Blocks/s | CPU (s) | Avg. cores | Peak RSS (MB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [eth-cl-cpp](results/mainnet-16002171-bulk-rattle.jsonl) ([second set](results/mainnet-16002171-bulk-prysm.jsonl)) | 6 | **19.281** | **12.97** | 79.32 | 4.11 | **694.27** |
| [eth-cl-rattle](results/mainnet-16002171-bulk-rattle.jsonl) | 4 | 27.981 | 8.93 | **56.64** | 2.02 | 1,177.05 |
| [Lodestar, native](results/mainnet-16002171-bulk-lodestar.jsonl) | 1 | 33.748 | 7.41 | 88.21 | 2.61 | 2,332.55 |
| [EthLambda](results/mainnet-16002171-bulk-ethlambda.jsonl) | 1 | 53.350 | 4.69 | 113.90 | 2.14 | 1,371.68 |
| [Erigon Caplin](results/mainnet-16002171-bulk-caplin.jsonl) | 1 | 83.123 | 3.01 | 510.65 | 6.14 | 1,968.09 |
| [Prysm](results/mainnet-16002171-bulk-prysm.jsonl) | 2 | 102.406 | 2.44 | 156.45 | 1.53 | 3,620.71 |
| [Lighthouse, cached keys](results/mainnet-16002171-bulk-lighthouse_cached.jsonl) | 1 | 108.573 | 2.30 | 304.36 | 2.80 | 2,604.39 |
| [Grandine](results/mainnet-16002171-bulk-grandine.jsonl) | 1 | 120.622 | 2.07 | 169.03 | 1.40 | 3,346.25 |
| [Nimbus](results/mainnet-16002171-bulk-nimbus.jsonl) | 1 | 127.039 | 1.97 | 127.01 | 1.00 | 2,414.33 |
| [Teku](results/mainnet-16002171-bulk-teku.jsonl) | 1 | 155.634 | 1.61 | 243.56 | 1.56 | 7,315.04 |

C++ took 18.920 s against Rattle and 21.436 s against Prysm. It used
78.09 and 84.67 CPU-seconds in those two sets, respectively. It finished
first in every pair. The change in C++ time between sets gives a sense of
run-to-run variability on the shared machine. Single observations are
useful for spotting large differences. They cannot resolve close rankings.

## Other measurements and caveats

* [eth-cl-blood](results/mainnet-16002171-bulk-blood.jsonl) took 40.523 s,
  101.35 CPU-seconds and 1,284.14 MB peak RSS. It rejected the signature
  control and reported all 250 slots with blocks as valid, including each
  state root. Its command skips the final state write. The recorded last
  state root comes from the signed block and matches the finalized header.
* The first Lighthouse adapter omitted state cache initialization and
  failed on the first genuine block. That attempt is excluded. The table
  uses the corrected adapter with parallel public key decompression,
  including the time and memory for building its cache. The corrected
  [bulk verification path without the key cache](results/mainnet-16002171-bulk-lighthouse.jsonl)
  also matched, taking 539.016 s, 562.37 CPU-seconds and 2,412.36 MB peak RSS.
  Caching gave 4.96× the throughput while using 192 MB more peak memory.
* [EthLambda](https://github.com/lambdaclass/ethlambda) is the full CL
  [paired with Ethrex](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/docs/developers/release-process.md).
  The separate [Ethrex light client](RESULTS.md#signed-sepolia-updates-against-ethrex)
  verifies light updates and has no equivalent full state replay here.

## Measurement boundary

The shared GCP Linux x86-64 VM had a 2.20 GHz Intel Xeon, 16 physical
cores and 32 logical CPUs. Each process had an affinity mask of eight
CPUs. Some runs overlapped on disjoint sets 0–7 and 8–15. Other workloads,
shared memory bandwidth and filesystem caches can affect the timings.
The same CPU allowance lets each implementation pick its own parallelism.

Elapsed time includes process startup, SSZ decoding, cache construction,
signature checks, slot and block processing, state-root checks and final
SSZ output to tmpfs. The clock stops on process exit. Input verification,
the negative control and hashing the output are outside the timed interval.
Linux `wait4` supplies user plus system CPU time and maximum resident
memory for each process, including the JVM for Teku. MB means 1,000,000 bytes.
Average cores divide CPU seconds by elapsed seconds. Blocks/s divides 250
by elapsed seconds. For multiple runs these ratios use the medians.

The [captured range](LIBP2P.md#restarting-at-a-missed-epoch-boundary) starts with the state at
16,001,920 and contains the [same signed Fulu blocks](results/mainnet-16002171.sha256)
through 16,002,171. Slot 16,002,012 was missed. The state SSZ SHA-256 is
`8e23715f4041a7ac5c673b57e1f001cbee1f2403bc9fb9f36471f9a597d57306`.
The [finalized mainnet header](results/mainnet-16002171-finalized.json)
records the corresponding tree root. The two hashes serve different purposes.

These are fresh-process consensus replays. Several clients use small
adapters that call their upstream transition functions. Node caches,
batching, compiler profiles and runtime defaults vary. These numbers do
not measure live head sync, peer traffic, execution, data availability,
fork choice, database work or validator duties.

See the [pinned builds and commands](../tools/replay250/README.md).
Run `python3 -B tools/replay250/summary.py` on a Linux test machine to
verify the stored logs and recompute the table.
