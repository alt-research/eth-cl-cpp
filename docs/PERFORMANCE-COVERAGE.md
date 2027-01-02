# What the client comparisons cover

The [250-block mainnet comparison](REPLAY-250.md) uses the same signed
Fulu blocks for every client and includes CPU time and peak resident memory.

The [paired replay results](RESULTS.md#comparing-client-commands-on-eight-cpus)
measure signed blocks from a saved checkpoint. They cover elapsed time and,
where available, process CPU time and peak resident memory. The [single-block
commands](RESULTS.md#signed-mainnet-block-15976033) include startup and writing
a full state. Neither experiment establishes which node keeps up best under
live peer, execution, validator and API load. The later watch-mode fix
has a [separate restart record](RESULTS.md#resuming-after-an-update-below-the-participation-threshold).
The timing tables identify the binaries actually measured.

## Range requester memory

The range command now uses the beacon command's
[streaming checkpoint reader](RESULTS.md#reading-the-mainnet-checkpoint)
for uncompressed SSZ. A [paired test](../tests/range_checkpoint_bench.py)
replayed 32 signed mainnet blocks from 15,999,744 through 15,999,776
over one Unix socket. Both builds rejected a wrong trusted root.
Each timed requester wrote the exact expected SSZ. The shared GCP guest
used CPUs 0–7 for the requester and the same untimed archive server.
This test excludes public networking, KZG columns and execution.

| [Four alternating pairs](results/mainnet-15999776-stream.jsonl) | Median wall s | Median CPU s | Median peak MB |
| --- | ---: | ---: | ---: |
| Buffered `67226feb5740` | 11.065 | 60.130 | 880.06 |
| Streaming `8b2beee0827e` | 10.450 | 59.755 | 576.44 |

Streaming used 34.5% less peak memory and finished 5.6% sooner by
median. It won all four pairs on both measures and three on CPU time.
This comparison isolates the C++ requester change. The cross-client
benchmarks below use different commands.

## Signed block replay

On January 1, the C++ binary `5a89ee589839` and Rattle v0.5.1 replayed
two mainnet ranges on the same eight GCP CPUs. Each comparison used
four alternating pairs, rejected a substituted signature and required
byte-identical states. Timings cover offline consensus replay, including
file I/O. They exclude the original peer downloads, KZG checks and
execution. C++ used about half the peak memory on both ranges, but
consumed more CPU in every pair.

| Final slot | Blocks | Wall s, C++ / Rattle | CPU s, C++ / Rattle | Peak MB, C++ / Rattle | C++ wall wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| [15,999,488](results/mainnet-15999488-rattle.jsonl) | 32 | 10.485 / 9.443 | 60.90 / 38.18 | 567.95 / 1,159.11 | 0/4 |
| [15,982,656](results/mainnet-15982656-rattle.jsonl) | 64 | 12.057 / 12.263 | 64.64 / 42.00 | 588.49 / 1,156.19 | 4/4 |

### Signed ranges before and after a native restart

The C++ binary `3da26335a035` and Rattle v0.5.1 each replayed
317 signed blocks in three separate commands using identical
inputs ([first 189](results/mainnet-16000064.sha256),
[last 128](results/mainnet-16000192.sha256)). The first started at slot
15,999,872. Each subsequent command used the preceding output as its
input. Slots 15,999,887, 15,999,934 and
16,000,042 were missed. The original [native sync](LIBP2P.md#restart-from-15999936-to-16000064)
checked finality and columns. Only signed consensus replay from disk
and writing the output state were timed here.

| Final slot | Blocks | Wall s, C++ / Rattle | CPU s, C++ / Rattle | Peak MB, C++ / Rattle | C++ wall wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| [15,999,936](results/mainnet-15999936-rattle.jsonl) | 62 | 11.548 / 11.704 | 62.63 / 40.05 | 587.67 / 1,161.71 | 3/4 |
| [16,000,064](results/mainnet-16000064-rattle.jsonl) | 127 | 14.609 / 17.240 | 68.54 / 46.01 | 602.54 / 1,172.84 | 4/4 |
| [16,000,192](results/mainnet-16000192-rattle.jsonl) | 128 | 14.305 / 17.005 | 68.50 / 45.42 | 642.46 / 1,157.31 | 4/4 |

Each row shows medians from four alternating pairs on logical CPUs 0–7
of one shared GCP guest. Both commands rejected substituted proposer
signatures. All 24 outputs matched the corresponding native checkpoint
byte for byte. C++ used less peak memory and more CPU time in every
pair. The 62-block elapsed times were close. For 127 blocks, C++
finished 15.3% sooner by median and used 49.0% more CPU time. For 128
blocks it finished 15.9% sooner and used 50.8% more CPU time.
The [offline verifier](../tests/compare_mainnet.py) checks the manifest,
linked checkpoints, binary hashes, controls, launch order and medians.

### January 1 signed replay comparisons

Four alternating pairs per workload used eight CPUs, signature rejection
controls and byte-identical final states. Each row gives medians for C++
build `2ea60454` and its reference in that order.

| Reference and signed blocks | Elapsed seconds | Speedup | CPU seconds | Peak RSS (MB) |
| --- | ---: | ---: | ---: | ---: |
| [Rattle v0.5.1, 128](results/mainnet-16000192-sync-rattle.jsonl) | 14.142 / 16.766 | 1.19× | 68.18 / 45.19 | 642.38 / 1,158.49 |
| [Prysm adapter, 64](results/mainnet-15982656-sync-prysm-8cpu-x86_64.jsonl) | 18.100 / 76.171 | 4.21× | 70.42 / 96.71 | 588.35 / 3,852.91 |

C++ finished first and used less peak memory in every pair. CPU time
was lower in all four Prysm pairs and 50.9% higher by median against
Rattle. The inputs differ between rows. The Prysm run shared a guest
with builds on other cores. Compare within each row only.

To investigate the CPU gap, [trial 029da76](https://github.com/alt-research/eth-cl-cpp/commit/029da76)
adapted [Rattle's batch lookup](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/transition/src/shared.rs#L418-L479).
It filtered candidate keys in one registry scan and checked each full
key before reusing a cached seat. Against the preceding C++ build on
[128 blocks](results/mainnet-16000192-committee-lookup.jsonl), CPU time
fell from 69.07 to 68.54 seconds and elapsed time from 14.604 to 14.546
seconds, with two elapsed wins each. On the [first two blocks](results/mainnet-16000066-committee-lookup.jsonl),
CPU increased from 6.71 to 7.00 seconds and elapsed from 2.501 to 2.621
seconds. The trial lost three of four short pairs. We retained the
original lookup pending a consistent improvement.

### Ordering dense attester lists

The C++ implementation adapts [Rattle's ordered bitmap](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/transition/src/attestations.rs)
for aggregates with at least 2,048 members. It limits scratch space
to eight 64-bit words per participant. Sparse lists, duplicates and
out-of-range indices retain comparison sorting and the same downstream
validation.

The [lookup benchmark](../tests/attesters_bench.cpp) uses the checkpoint
at 16,000,064 and the first 31 [archived blocks](results/mainnet-16000192.sha256)
in that epoch. With a warm committee cache, 87 attestations selected
664,715 indices. On one CPU, [six alternating pairs](results/mainnet-16000095-attesters.jsonl)
reduced the median from 47.80 to 11.14 ms (4.29×). All six pairs favored
the bitmap and returned the same ordered index digest. Each sample
averaged 12 passes. Build `build/attesters-bench` against the baseline
and candidate transition objects and run each with the same config,
checkpoint and ordered block files. Loading, shuffling, signature checks
and applying blocks are outside the lookup timer.

**Full replay was effectively tied.** With eight CPUs and signature
checks, [128 blocks](results/mainnet-16000192-dense.jsonl) took 14.407
vs 14.401 seconds, with CPU time of 68.97 vs 68.57 seconds. The bitmap
won four elapsed pairs but only one CPU pair out of six. The [two-block
prefix](results/mainnet-16000066-dense.jsonl) took 2.544 vs 2.550
seconds, three wins each, with median peak RSS up 0.25 MB. The isolated
lookup improvement does not close the full replay CPU gap.

### Signed replay across ten epochs

After the [native restart](LIBP2P.md#restart-from-16000192-to-16000512),
we replayed [317 signed blocks](results/mainnet-16000512.sha256) from
16,000,192 to 16,000,512. The bitmap build and Rattle v0.5.1 each
rejected the modified signature. All eight timed outputs matched the
native checkpoint byte for byte. The [four alternating pairs](results/mainnet-16000512-rattle.jsonl)
ran on CPUs 0–7 of a shared GCP guest. They include loading, replay
and saving, and exclude networking, KZG and execution.

| Median | C++ | Rattle | Lower in all four pairs |
| --- | ---: | ---: | --- |
| Elapsed seconds | 23.147 | 34.016 | C++ |
| Peak RSS (MB) | 781.31 | 1,189.15 | C++ |
| CPU seconds | 86.56 | 62.64 | Rattle |

Throughput was 1.47× higher and peak memory was 34.3% lower for C++.
It used 38.2% more CPU time. This range is longer than the 128-block
comparison, so the difference between the two speedups cannot be
attributed to bitmap ordering.

### Replaying the finalized restart through 16,000,759

Starting with the [restart file at 16,000,640](LIBP2P.md#restarting-from-a-signed-finalized-state),
both beacon commands replayed the same 119 signed blocks and produced
the exact native candidate SSZ. Both rejected a substituted signature.
The [four alternating pairs](results/mainnet-16000759-rattle.jsonl)
used CPUs 0–7 on the same shared guest, including startup and the SSZ
write. The timer excluded networking, column checks and execution.

| Median | C++ `373af1dcb695` | Rattle v0.5.1 | Lower in all four pairs |
| --- | ---: | ---: | --- |
| Wall seconds | 13.544 | 15.910 | C++ |
| CPU seconds | 66.88 | 44.21 | Rattle |
| Peak MB | 605.97 | 1,162.20 | C++ |

C++ finished 14.9% sooner and used 47.9% less peak memory. It consumed
51.3% more CPU time. [Rattle batches public key checks](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/bls/src/signatures.rs#L71-L95).
C++ still validates each new key with blst. This comparison measures
the full commands and cannot attribute the CPU gap to one function.

### Replaying the finalized restart through 16,000,884

The same binaries replayed [212 signed blocks](results/mainnet-16000884.sha256)
from 16,000,672 on CPUs 0–7. Both clients rejected the substituted
signature. All eight runs matched the [native post-state](LIBP2P.md#restarting-from-a-signed-finalized-state).
Each fresh process loaded the state and wrote the result. The benchmark
excludes networking, columns and execution. A live peer trial used a
different CPU set on the same guest.

| [Four alternating pairs](results/mainnet-16000884-rattle.jsonl) | C++ | Rattle v0.5.1 | Lower in all four pairs |
| --- | ---: | ---: | --- |
| Median wall seconds | 17.898 | 23.945 | C++ |
| Median CPU seconds | 76.02 | 52.38 | Rattle |
| Median peak MB | 682.99 | 1,162.15 | C++ |

C++ finished 25.3% sooner and used 41.2% less peak memory. Rattle
retained the CPU advantage. C++ used 45.1% more CPU time.

### Four and eight workers on the same signed replay

Both clients replayed [216 signed blocks](results/mainnet-16000730.sha256)
from slot 16,000,512 to 16,000,730 on the same GCP guest. Each row
summarizes four alternating pairs of fresh processes. Both clients
rejected a substituted signature and produced identical post-state
bytes on every valid run. The command included state I/O and excluded
networking, columns and execution. Concurrent peer work used separate CPUs.

| Workers and CPU set | C++ wall s | Rattle v0.5.1 wall s | C++ CPU s | Rattle CPU s | C++ peak MB | Rattle peak MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [4 on 0–3](results/mainnet-16000730-rattle4.jsonl) | 26.291 | 28.576 | 75.77 | 52.79 | 689.07 | 1,097.79 |
| [8 on 0–7](results/mainnet-16000730-rattle.jsonl) | 17.762 | 24.529 | 76.41 | 52.88 | 689.07 | 1,182.27 |

C++ finished sooner and used less peak memory in all eight pairs.
The median elapsed time advantage grew from 8.0% to 27.6% with more
workers. Rattle used less CPU time in every pair. Halving the worker
count left C++ using 43.5% more CPU time, close to the 44.5% gap at
eight workers.

### Replaying 370 distinct mainnet blocks

The three overlapping [signed restart archives](LIBP2P.md#restarting-from-a-signed-finalized-state)
covered slots 16,000,513–16,000,884. Before timing, the runner compared
every duplicate file byte for byte, checked all three manifests and kept
one copy of each block. The sorted, deduplicated manifest had SHA-256
`31af5544c8836b51aa26d567326c5e05c340007a521cdea983f9693897b894eb`.
Both clients loaded the state at 16,000,512, rejected the substituted
signature and wrote the expected SSZ at 16,000,884 on all valid runs.

| [Four alternating pairs](results/mainnet-16000884-combined.jsonl) | C++ | Rattle v0.5.1 | Lower in every pair |
| --- | ---: | ---: | --- |
| Median wall seconds | 25.225 | 37.442 | C++ |
| Median CPU seconds | 92.95 | 66.59 | Rattle |
| Median peak MB | 790.16 | 1,186.97 | C++ |

On CPUs 0–7 C++ took 32.6% less elapsed time and used 33.4% less
peak memory. Its CPU time was 39.6% higher. These are cold offline
replays with file I/O. Live peer work on the guest used separate CPUs.
The benchmark excludes networking, column verification and execution.

### Reusing validated signer keys

To address the CPU gap we adapted [Rattle's HalfKey layout](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/bls/src/signatures.rs#L35-L59).
Each 96-byte entry stores the original compressed key and the validated
y coordinate. On a full byte match, including the sign bit, blst converts
the encoded x coordinate to field form. This saves the work of compressing
the cached point on each lookup. New and changed keys still undergo full
validation. The [unit tests](../tests/unit.cpp) compare both signs of 32
points with blst before and after reuse.

On the same 370 signed blocks, the [four alternating pairs](results/mainnet-16000884-half-key.jsonl)
gave lower elapsed and CPU time in every pair against the preceding C++
build. Median elapsed time fell from 24.893 to 24.174 seconds (2.9%) and
median CPU time from 96.35 to 93.42 seconds (3.0%). Median peak memory
was effectively unchanged at 789.86 and 789.80 MB, with two wins each.
Both builds rejected the altered signature and reproduced the same SSZ.

The [32-block comparison](results/mainnet-15999488-half-key.jsonl)
showed little change. The new build took 9.552 seconds against 9.584,
and median CPU time rose slightly from 59.61 to 59.66 seconds.

We then compared the updated C++ binary directly with Rattle v0.5.1
on each workload. Each row gives medians over four alternating pairs on
CPUs 0–7. Each pair used identical inputs and required identical output.

| Signed blocks | Wall s, C++ / Rattle | CPU s, C++ / Rattle | Peak MB, C++ / Rattle | C++ wall wins |
| --- | ---: | ---: | ---: | ---: |
| [32](results/mainnet-15999488-half-key-rattle.jsonl) | 9.937 / 9.599 | 61.99 / 38.93 | 567.60 / 1,158.71 | 1/4 |
| [370](results/mainnet-16000884-half-key-rattle.jsonl) | 24.053 / 37.527 | 90.21 / 66.54 | 789.76 / 1,183.81 | 4/4 |

C++ finished the long replay 35.9% sooner. Rattle remained faster on
the short replay by median. C++ used less peak memory in all eight pairs
and Rattle used less CPU time in all eight.

### Learning from Rattle's short replay

[Rattle preloads signer keys](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/bin/beacon/src/commands.rs#L545-L586).
We tried parallel preloading in C++ while retaining individual key checks.
On the same 32 signed blocks ending at 15,999,488, the
[preload experiment](results/mainnet-15999488-preload.jsonl) won one of
four alternating pairs. Median elapsed time was 9.620 seconds against
9.593 for the existing C++ binary. Median CPU time was 59.87 against
59.93 seconds, and peak memory grew from 567.83 to 570.22 MB.
A [separate experiment](results/mainnet-15999488-partial.jsonl) used
smaller work units and combined partial sums once per worker. It won
three pairs but took 9.612 seconds at the median against 9.611, with
59.66 against 59.84 CPU seconds. Neither change shipped.

On [161 signed mainnet blocks](results/mainnet-16001507-rattle.jsonl)
from a fresh restart at 16,001,344, C++ finished in 15.457 seconds
against Rattle v0.5.1's 21.144 seconds at the median. C++ finished
26.9% sooner and used less peak memory (682.84 against 1,180.58 MB).
Rattle used less CPU time in all four pairs (49.84 against 71.50
seconds). All eight runs reproduced the same SSZ and both clients
rejected the altered signature. These are eight-thread offline replay
measurements on CPUs 0–7. They exclude peer acquisition and execution.

We repeated this comparison with the same binaries and CPU allocation
on [193 signed blocks](results/mainnet-16001666-rattle.jsonl) from
16,001,472 through the [native candidate at 16,001,666](results/mainnet-16001666-native.txt).
Both rejected the altered signature. All eight timed outputs matched
the native checkpoint bytes.

| Median cost | C++ | Rattle v0.5.1 | C++ wins |
| --- | ---: | ---: | ---: |
| Elapsed seconds | 16.882 | 23.698 | 4/4 |
| CPU seconds | 75.01 | 53.00 | 0/4 |
| Peak MB | 621.86 | 1,179.89 | 4/4 |

C++ finished 28.8% sooner and used 47.3% less peak memory. Its CPU
cost was 41.5% higher. This result measures offline signed block replay.
The fork-choice cache described below is outside that command.

With the shared validator page build, [99 signed blocks](results/mainnet-16001827-rattle.jsonl)
from 16,001,728 to 16,001,827 took 13.837 seconds in C++ and 16.466
in Rattle v0.5.1 at the median. Peak RSS was 634.0 versus 1,170.5 MB.
C++ won both measures in all four alternating pairs. Rattle won CPU
time in all four, at 47.01 versus 70.29 seconds. Both rejected the
changed signature and all eight outputs matched the native candidate.
Replay used CPUs 0–7 while a separate peer session used CPUs 16–23
on the same guest. This command maintains one chain state, so the
fork-choice memory savings do not carry over directly.

We compared [84709a1](https://github.com/alt-research/eth-cl-cpp/commit/84709a1217a8c24896a12624a063b79ac9e89a52)
on those same 99 blocks with two reference clients. Each row is a
separate set of four alternating pairs. The commands ran on logical
CPUs 0–7. Live retrieval used sibling hardware threads during part of
the Prysm comparison. All 16 outputs matched and each command rejected
the altered proposer signature.

| Reference | Median wall s, C++ / reference | CPU s, C++ / reference | Peak MB, C++ / reference |
| --- | ---: | ---: | ---: |
| [Prysm transition adapter](results/mainnet-16001827-index-prysm.jsonl) | 13.277 / 75.005 | 67.13 / 103.62 | 634.27 / 3,817.29 |
| [Rattle v0.5.1](results/mainnet-16001827-index-rattle.jsonl) | 13.229 / 15.733 | 66.65 / 44.64 | 634.41 / 1,174.09 |

C++ used less wall time and peak memory in every pair. It used less
CPU time in all four Prysm pairs and 49.3% more at the median against
Rattle, losing all four. This measures offline consensus transitions,
including process startup and SSZ I/O. The Prysm adapter checks the
proposer before calling the transition API. The comparison excludes
peer sync, fork choice, data availability and execution.

### Reuse the execution payload header

From Bellatrix through Fulu, C++ now hashes a view of the block body
with the freshly computed payload header. This uses the SSZ equivalence
of full and blinded blocks to avoid hashing transactions and withdrawals
again when updating the state. The view lasts for one call. Gloas and
later blocks carry a bid and use their original path.

The [100 signed blocks](results/mainnet-16001988.sha256) start after
the missed slot at 16,001,888. Each row used four alternating pairs on
CPUs 0–7 with the same initial state, a byte comparison of the final
SSZ and an invalid proposer signature control. Live retrieval used
separate cores. These offline timings exclude networking and execution.

| Reference | Median wall s, C++ / reference | CPU s, C++ / reference | Peak MB, C++ / reference |
| --- | ---: | ---: | ---: |
| [Previous C++](results/mainnet-16001988-header-previous_cpp.jsonl) | 13.646 / 14.019 | 67.69 / 67.98 | 623.62 / 621.93 |
| [Rattle v0.5.1](results/mainnet-16001988-header-rattle.jsonl) | 13.507 / 16.484 | 67.36 / 45.52 | 623.36 / 1,171.53 |

Wall time improved in all eight pairs. Against the previous build,
median wall time fell 2.7% and peak memory rose 1.7 MB. C++ used less
memory than Rattle in all four pairs but consumed 48% more CPU time at
the median. Header reuse alone leaves most of the CPU gap open.

### Consuming all eight decisions in each shuffle byte

[Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/consensus/swap_or_not_shuffle/src/shuffle_list.rs#L110-L159)
retains the current byte when visiting mirrored positions in descending
order. C++ already shared a digest across 256 positions. It now processes
eight masked swaps at a time within each digest. Partial bytes at pivots
and worker boundaries still use individual swaps.

Each sample processes four 90-round reverse shuffles of 644,039 indices,
after one warmup. Seeds are 32-byte little-endian integers 1 through 4.
Timing includes pivot generation and permutation. It excludes filling
the input, hashing the entire output and checking every 503rd position
against the C++ indexed implementation. All four output hashes matched
across both C++ builds and the upstream Rust function. Each row used six
alternating pairs on the same GCP guest.

| Reference | CPUs | Median wall ms, C++ / reference | CPU ms, C++ / reference | C++ wall wins |
| --- | ---: | ---: | ---: | ---: |
| [Lighthouse shuffle_list](results/shuffle-644039-lighthouse.jsonl) | 1 | 278.7 / 534.0 | 278.6 / 533.8 | 6/6 |
| [Previous C++](results/shuffle-644039-1.jsonl) | 1 | 282.7 / 498.2 | 282.6 / 498.0 | 6/6 |
| [Previous C++](results/shuffle-644039-8.jsonl) | 8 | 66.2 / 93.2 | 404.9 / 594.9 | 6/6 |

The component took 47.8% less wall time than Lighthouse on one CPU.
The two implementations also use different hashing libraries. The
previous C++ comparison isolates the loop change. To reproduce on
64-bit Linux, point `LIGHTHOUSE` at a local checkout and use a fresh
directory for the reduced Cargo workspace. Cargo kept the package
versions and checksums from the upstream lock file in this run.

```sh
make build/shuffle-bench
work=$(mktemp -d)
git -C "$LIGHTHOUSE" archive b31bb4ede94963a33392ab1925f530650dd70ea0 \
  Cargo.lock consensus/fixed_bytes consensus/swap_or_not_shuffle | tar -x -C "$work"
mkdir "$work/src"
cp tools/lighthouse-shuffle.toml "$work/Cargo.toml"
cp tools/lighthouse_shuffle.rs "$work/src/main.rs"
(cd "$work" && cargo build --release -p shuffle-lighthouse)
taskset -c 0 python3 -B tests/compare_shuffle.py build/shuffle-bench \
  "$work/target/release/shuffle-lighthouse" "$work/result.jsonl" --lighthouse
```

### Cold replay through 16,002,171

The component improvement did not translate into a faster cold replay.
On [250 signed mainnet blocks](results/mainnet-16002171.sha256), C++
`a6f1a0946268` took 1.4% longer than the previous C++ build by median.
It beat Rattle v0.5.1 in all four pairs on elapsed time and peak memory,
but used 38.9% more CPU time. Each comparison used CPUs 0–7, alternating
order, identical state bytes and rejection of a substituted proposer
signature. Peer retrieval ran on separate cores. Timings include file
I/O and exclude networking, column checks and execution.

| Reference | Median wall s, C++ / reference | CPU s, C++ / reference | Peak MB, C++ / reference | C++ wall wins |
| --- | ---: | ---: | ---: | ---: |
| [Previous C++](results/mainnet-16002171-byte-previous_cpp.jsonl) | 19.458 / 19.188 | 79.79 / 79.83 | 711.19 / 711.23 | 1/4 |
| [Rattle v0.5.1](results/mainnet-16002171-byte-rattle.jsonl) | 19.170 / 29.105 | 79.87 / 57.51 | 711.29 / 1,175.82 | 4/4 |

On [one CPU with the same inputs and binaries](results/mainnet-16002171-byte-1cpu-rattle.jsonl),
Rattle finished first in both alternating pairs. Its median was 57.109 s
against 78.760 s for C++. The C++ peak was lower in both pairs, with a
median of 710.30 MB against 1,093.69 MB. The eight-CPU throughput win
depends on parallelism.

The [denser registry build](results/mainnet-16002171-density-rattle.jsonl)
repeated this 250-block test on eight CPUs. C++ finished sooner and used
less peak memory in all four alternating pairs. Medians were 19.039 s
and 694.25 MB for C++ versus 28.199 s and 1,173.06 MB for Rattle v0.5.1.
Rattle used less CPU time in every pair, 56.90 s versus 79.11 s.
Both rejected a substituted signature and reproduced the reference SSZ.

To locate the CPU cost, a separate [one-worker diagnostic run](results/mainnet-16002171-profile.txt)
measured thread CPU time inside `Shared::sum_indices` on these 250 blocks.
Of 80.03 CPU seconds through the last block, 61.03 went to aggregation,
including 12.77 for public key decompression and infinity checks and
41.46 for individual subgroup checks. The first 32 blocks accounted
for 643,878 of 644,039 first-use keys. The remaining 218 blocks added
only 161. The resulting SSZ matched the same reference. This instrumented
run includes clock reads and does not time Rattle's implementation.

Each row starts with `profile` and a block count. The next four fields
are cumulative thread CPU nanoseconds for the process's main thread,
aggregation, decompression and subgroup checks. The last three count
new entries, changed keys and cache hits. The checks use the same blst
calls and preserve the rejection of invalid public keys.

### Two signed candidate rounds

Rattle's lower CPU cost on cold replay motivated a test of repeated
public key validation. Like [Rattle's index lookup](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/transition/src/shared.rs#L127-L146),
the C++ requester checks that each retained key still matches the
registry. It now keeps decoded points across signed candidate rounds,
even when restarting from an earlier finalized block. All new keys still
undergo individual blst checks.

The [native loopback benchmark](../tests/attested_rounds.py) replayed
two public mainnet archives ending at 16,000,730 and 16,000,759. The
last block in each archive signed its predecessor. The first requester
advanced from 16,000,512 to candidate 16,000,729. The second started
from the finalized state at 16,000,640 and reached candidate 16,000,758.
Both modes wrote identical files for both candidates and both finalized
states. They selected the same four peers in each comparison.

| [Four alternating pairs](results/mainnet-16000758-rounds.jsonl) | Median wall s | Median CPU s | Median peak KiB |
| --- | ---: | ---: | ---: |
| Two cold processes | 33.215 | 148.065 | 678,530 |
| One process with two rounds | 25.745 | 92.495 | 678,610 |

One process finished 22.5% sooner and used 37.5% less CPU time by
median, winning all four pairs on each measure. Median peak RSS rose
80 KiB. It retained 644,328 keys after round one and 644,330 after
round two. Measurements include requester startup, native loopback,
proof and block verification, checkpoint reads and all four writes.
The timer excludes server setup, server CPU, live epoch waits, column
checks and execution. All processes used CPUs 0–7 of a shared GCP guest.
The result includes avoided process startup and does not isolate the
cache alone. Live peer trials on CPUs 16–23 overlapped part of the
benchmark. Both jobs shared the guest's memory and disk.

To repeat with the two archives, use the proven finalized states as
`restart` and `expected`. The harness reads the anchor and terminal roots
from each manifest. Use a guest with GNU time and room for four
uncompressed states in the temporary directory.

```sh
taskset -c 0-7 python3 -Bu tests/attested_rounds.py build build/libp2p-native \
  "$config" "$start" "$first_range" "$restart" "$second_range" "$expected" \
  --blob-epoch 419072 --max-blobs 21 --pairs 4
```

### Consecutive signed ranges in one C++ process

On January 1, 2027 a GCP worker replayed two 32-block ranges from
15,999,456 through 15,999,520. The [four trials](results/mainnet-15999520-signers.jsonl)
used the same executable with eight threads pinned to CPUs 0–7. Two
calls to `sync_range` shared one `SignerPoints` instance in the enabled
trials. The other calls used the default empty cache. Trial order was
off, on, on, off. Each row below is a median of two observations.

| Cache between ranges | First wall s | Second wall s | Total wall s | Total CPU s | Peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Off | 9.305 | 9.292 | 18.597 | 119.365 | 895,950 |
| On | 9.174 | 2.277 | 11.451 | 64.065 | 897,866 |

The second range reused most of the 644,883 decoded keys retained after
the first range. Total wall time fell 38.4% and peak RSS rose 0.21%.
Every trial checked both target roots at both boundaries and produced
identical final SSZ. A separate run corrupted the signature of block
15,999,489 and failed verification with the cache enabled.

The timer covers signed replay from in-memory BlocksByRange frames.
It excludes loading the anchor, network I/O, Status, KZG, execution and
the final SSZ byte comparison. Peak RSS includes setup. These numbers
measure C++ cache reuse only. The cold process comparisons above remain
the relevant measurements against Rattle.

### December comparisons

The December 30 GCP runs below used the same public input and output state
within each workload. Both executables had to reject a substituted proposer
signature and return byte-identical post-state SSZ on every timed attempt.
The 64-block mainnet ranges start at slot 15,982,593 unless marked
otherwise. The 32-block mainnet range starts at 15,985,921 and Orb at
13,441. Times include
reading and writing files. Peak memory is in decimal MB. CPU seconds sum
user and system time over all threads.

| Workload | C++ binary | Reference | Wall s, C++ / reference | CPU s, C++ / reference | Peak MB, C++ / reference | C++ wall wins |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| [32 mainnet, 8 CPUs](results/mainnet-native-rattle-32-x86_64.jsonl) | `100ddc9ebdba` | Rattle v0.5.1 | 8.972 / 8.305 | 51.95 / 28.56 | 573.41 / 1,166.56 | 0/4 |
| [64 mainnet from 15,986,017, 8 CPUs](results/mainnet-native-rattle-64-x86_64.jsonl) | `100ddc9ebdba` | Rattle v0.5.1 | 9.985 / 10.747 | 54.19 / 30.86 | 591.62 / 1,167.03 | 4/4 |
| [64 mainnet, 8 CPUs](results/mainnet-verified-rattle-8cpu-x86_64.jsonl) | `100ddc9ebdba` | Rattle v0.5.1 | 10.280 / 10.327 | 54.79 / 30.79 | 587.98 / 1,154.47 | 3/4 |
| [64 mainnet, 8 CPUs](results/mainnet-read-rattle-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | Rattle v0.5.1 | 11.916 / 13.043 | 63.62 / 42.03 | 588.29 / 1,155.31 | 6/6 |
| [64 mainnet, 1 CPU](results/mainnet-read-rattle-1cpu-x86_64.jsonl) | `a518c7fd2b5a` | Rattle v0.5.1 | 63.118 / 41.649 | 62.73 / 41.62 | 588.38 / 1,093.55 | 0/2 |
| [32 Orb, 8 CPUs](results/orb-read-rattle-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | Rattle v0.5.1 | 0.553 / 1.438 | 1.35 / 1.79 | 35.67 / 50.83 | 8/8 |
| [64 mainnet, 8 CPUs](results/mainnet-read-prysm-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | Prysm adapter | 12.527 / 73.765 | 65.12 / 98.27 | 588.21 / 3,851.23 | 4/4 |
| [64 mainnet, 8 CPUs](results/mainnet-read-teku-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | Teku 26.12.1 | 12.124 / 132.113 | — | — | 4/4 |

On the [32 blocks obtained from mainnet peers](LIBP2P.md#mainnet-proof-and-column-failover),
Rattle finished first in all four pairs. C++ took 8.0% longer by median
wall time and used 50.8% less peak memory. Peer downloads and KZG column
checks happened before timing. On 64 blocks from 15,986,017, C++ finished
first in all four pairs, taking 7.1% less wall time by median. On the
earlier 64-block interval its median was within 0.5% of Rattle. These are
different inputs. C++ used less peak memory and more CPU time in all
twelve pairs with this binary. The timing
covers signed consensus replay only. The [execution witness checks](MAINNET-ENGINE.md)
used a separate interval and ran outside the benchmark.

On eight CPUs the `a518c7fd2b5a` reader delivered 5.37 versus 4.91 mainnet
blocks/s and 57.84 versus 22.25 Orb blocks/s against Rattle. Rattle used
less mainnet CPU time in all six pairs. That C++ build used 51.4% more
CPU time and 49.1% less peak memory. On one CPU, Rattle won both pairs,
finishing in 41.65 s against 63.12 s. Cold public-key checks remain a major
cost. Each new key goes through individual blst validation. Orb uses a
different signature scheme.

The [mainnet baseline](results/mainnet-current-rattle-8cpu-x86_64.jsonl)
with C++ `071070c1a067` lost three of four pairs before the change.
Its [Orb baseline](results/orb-current-rattle-8cpu-x86_64.jsonl) won eight
of eight. To isolate the [checkpoint changes](RESULTS.md#reading-the-mainnet-checkpoint),
compare builds within their own alternating pairs. These guests are shared.
The Prysm adapter checks the proposer before calling the transition API.
C++ used 65.12 versus 98.27 CPU seconds and less memory in all four pairs.
Teku includes JVM and Docker startup. Its times ranged from 91.64 to
147.95 seconds. The launcher's counters do not measure the JVM's CPU time
or memory. Earlier, different fixtures include both a
[Hoodi loss](results/release-hoodi.jsonl) and a
[Sepolia win](results/release-sepolia.jsonl) against Rattle.

## One signed mainnet block

The [same C++ binary](results/mainnet-15976033-read-8cpu-x86_64.jsonl)
also ran alongside Lighthouse, Nimbus and Teku on block 15,976,033.
These fresh processes read a 341 MB state and wrote the full post-state.
The four qualifying clients all rejected the changed proposer signature.
The standalone Prysm command returned the expected root for the altered
block and was excluded. The 64-block Prysm adapter above checks signatures.

| Command, 8 CPUs | Median | Range across four rounds |
| --- | ---: | ---: |
| C++ beacon | 3.934 s | 2.777–4.279 s |
| Nimbus ncli | 23.895 s | 21.123–28.672 s |
| Teku 26.12.0 | 41.843 s | 36.346–57.063 s |
| Lighthouse lcli v8.3.3 | 66.333 s | 58.406–106.259 s |

The starting client rotated each round. Teku and Lighthouse include
container startup. The wide ranges on this shared guest limit conclusions
about small differences. These measurements do not estimate time per block
inside a running node.

## Advancing one empty epoch

All four commands read the same mainnet state at 15,976,032 and wrote
the same synthetic state after 32 empty slots. The benchmark used the
pre-change C++ executable `071070c1a067`, one excluded warm-up and four
rotating timed rounds on CPUs 0–7. Every output matched the pinned SHA-256.
This includes startup, an epoch transition and SSZ I/O. It excludes block
and signature processing. Lighthouse and Teku include Docker startup.

| [Command](results/mainnet-empty-32-8cpu-x86_64.jsonl) | Median | Observed range | Time / C++ time |
| --- | ---: | ---: | ---: |
| C++ beacon | 3.323 s | 3.224–3.559 s | 1.00× |
| Lighthouse lcli v8.3.3 | 16.564 s | 15.848–17.238 s | 4.98× |
| Nimbus ncli | 22.680 s | 22.012–23.537 s | 6.82× |
| Teku 26.12.0 | 31.363 s | 29.960–34.718 s | 9.44× |

For the [runner](../tools/compare-empty-slots.py), put the pinned
`anchor.ssz` and `config.yaml` in the input directory. Use the same ncli
and local container images as the [signed single-block comparison](RESULTS.md#signed-mainnet-block-15976033).

```sh
taskset -c 0-7 python3 -B tools/compare-empty-slots.py "$input" --cpp build/beacon --nimbus "$ncli" --runs 4
```

## Included attestations and fork choice

Fork choice reuses one committee calculation across votes included in the
same block. Standalone votes still undergo independent signature checks.
A duplicate block retries votes for targets that may have become known.
Each timed command produced the same observation trace as its reference.

| Whole command on eight CPUs | Median before / after | Peak MB before / after | Faster pairs |
| --- | ---: | ---: | ---: |
| [Orb, 177 blocks and 176 envelopes](results/branch-read-blocks-8cpu-x86_64.jsonl) | 4.325 / 3.845 s | 105.34 / 105.96 | 6/6 |
| [Orb, 451 single votes](results/branch-read-singles-8cpu-x86_64.jsonl) | 0.214 / 0.187 s | 38.70 / 38.70 | 5/6 |
| [Fulu, signed mainnet block 15,982,657](results/branch-fulu-included-8cpu-x86_64.jsonl) | 3.036 / 2.862 s | 748.72 / 748.76 | 2/4 |

Orb replay assumed valid execution and available data. The singles case
includes two blocks and its results cannot isolate included votes. The
mainnet test used consensus only and assumed data availability. Both builds
had the same 512 MiB limit for signed checkpoint anchors. They differed
only in the fork-choice implementation. Three aggregates voting for the
anchor carried 19,953, 1,224 and 29 participant bits. CPU time fell from
5.44 to 5.13 seconds, but wall wins split evenly.

Run the [Fulu comparison](../tests/branch_mainnet_bench.py) with the public
checkpoint at 15,982,656 and the two archive ranges ending at 15,982,656
and 15,982,688. Verify the stored measurements without those fixtures using
the last two commands.

```sh
taskset -c 0-7 python3 -B tests/branch_mainnet_bench.py "$before" "$after" "$config" "$state" "$first" "$second" --pairs 4
python3 -B tests/compare_performance.py
python3 -B tests/compare_empty_slots.py
```

### Keeping validated keys across fork-choice imports

[Rattle's indexed key lookup](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/transition/src/shared.rs#L74-L146)
motivated testing reuse across consecutive block imports. A key at a
given index can differ between branches, as
[Lighthouse documents for Gloas deposits](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/beacon_chain/src/validator_pubkey_cache.rs#L91-L111).
Each C++ fork-choice store now retains validated signer points from
successful same-fork imports. Every lookup compares all 48 bytes of the
compressed key with the current branch's registry. A mismatch requires
fresh validation. A failed transition discards the borrowed cache.
Standalone votes still use independent checks.

The [paired benchmark](../tests/branch_signers_bench.py) starts from
mainnet slot 16,001,344 and imports 64 signed blocks through 16,001,410.
It checks the head and post-state at all 67 slots, including the anchor
and two missed slots. Both builds rejected an altered block signature.
The two binaries used the same 24,576 MiB snapshot estimate and 20 GiB
address-space limit. The default snapshot budget stopped the original
run after six retained states. Timed runs used four threads on CPUs 0–3,
assumed availability and excluded Engine execution.

Across [four alternating pairs](results/mainnet-16001410-signers.jsonl),
the cache reduced median elapsed time from 100.155 to 83.714 seconds
(16.4%) and CPU time from 203.64 to 136.17 seconds (33.1%). Both
improved in every pair. Peak RSS increased in every pair, from 14.586
to 14.648 GB at the median. The observation traces were byte-identical.
These figures compare two C++ builds. The separate Rattle block replay
does not run this fork-choice schedule.

To repeat the comparison, use the signed anchor and its state, followed
by the directory containing the [signed block files](results/mainnet-16001507.sha256).
Both builds need the snapshot budget option. The baseline uses a fresh
signer cache for every block.

```sh
taskset -c 0-3 python3 -B tests/branch_signers_bench.py "$before" "$after" \
  "$config" "$state" "$anchor_block" "$blocks" --blocks 64 --pairs 4
```

### Sharing validator rows across fork-choice snapshots

On the same 64-block schedule, a diagnostic build recorded 36 distinct
validator arrays across the 65 retained states. Each held 2,429,088 rows
of 144 bytes. A single exit could copy about 350 MB. The pending deposit
queue held around 80 entries.

[Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/consensus/types/src/state/beacon_state.rs#L75-L80)
stores validator updates by index.
[Prysm](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/state/state-native/setters_validator.go#L45-L73)
shares validator storage and records changes to individual rows. The
C++ implementation keeps a dense base and copies pages of 256 validators
on the first transition edit to a shared page. A full page is 36 KiB on
this build. Hashing and indexed lookups can read the pages directly.
Requesting a contiguous vector materializes the complete registry, and
an append or a public mutable reference still requires private storage.
Registries below 2,048 entries keep the original whole-vector behavior.

We ran [four alternating pairs](results/mainnet-16001410-pages.jsonl)
with signer caching enabled in both C++ builds. The input, CPU affinity,
limits and signature control were the same as in the preceding benchmark.
All eight runs reproduced the same 67 head and state observations. These
are medians on a shared GCP guest. Peer discovery and live sync used
separate cores during parts of this run.

| Cost | Whole registry | Shared pages | Reduction | Pairs improved |
| --- | ---: | ---: | ---: | ---: |
| Peak RSS, GB | 14.649 | 3.820 | 73.9% | 4/4 |
| Elapsed seconds | 91.245 | 78.833 | 13.6% | 4/4 |
| CPU seconds | 145.10 | 131.19 | 9.6% | 4/4 |

These measurements compare C++ storage strategies. They do not measure
Lighthouse or Prysm on this schedule. The snapshot budget still uses
the encoded state size, so the default limit on retained states is unchanged.

### Keeping a validator index for direct children

[Rattle](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/transition/src/shared.rs#L413-L477)
retains known validator positions and compares keys with the current
registry. [Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/beacon_chain/src/validator_pubkey_cache.rs#L91-L111)
accounts for diverging deposits. In C++ the first sync committee lookup
on each block rebuilt an 8,388,608-slot table for 2,429,088 validators.
The table now follows a successful block to its direct child through
Heze. A lookup scans newly appended validators and compares complete
keys on collisions. A sibling can have a different key at the same
position, so a parent mismatch discards the table. A failed transition
also drops it. Izar permits key changes and skips reuse.

Both builds in the [four alternating pairs](results/mainnet-16001410-index.jsonl)
used shared pages and signer caching. They rejected the altered signature
and matched all 67 head and state observations on the same 64 signed
Fulu blocks. The comparison used logical CPUs 0–3 on a shared GCP guest.
Live sync used 16–23, which includes sibling hardware threads. The timed
command assumed availability and excluded execution.

| Median cost | Rebuild per block | Reuse on children | Pairs improved |
| --- | ---: | ---: | ---: |
| Elapsed seconds | 80.639 | 63.906 | 4/4 |
| CPU seconds | 134.93 | 115.62 | 4/4 |
| Peak RSS, GB | 3.820 | 3.853 | 0/4 |

Elapsed time fell 20.8% and CPU time fell 14.3%. Retaining the table
cost about 33.5 MB of peak memory. This compares two C++ fork-choice
builds. The single-state replay command already retained its index.

### Caching justified balances

[Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/consensus/proto_array/src/justified_balances.rs#L7-L54)
derives voting weights from the justified state. The C++ tally now
keeps the nonzero weights and validator indices for one justified
checkpoint. Either a root or epoch change rebuilds the weights. Every
tally still reads current votes and equivocations. Pruning can change
entry positions, so the cache holds no pointers or indices into the
block tree.

The [four alternating pairs](results/mainnet-16001410-balances.jsonl)
used the same 64 signed Fulu blocks and four logical CPUs on a shared
GCP guest. A native range request overlapped part of the benchmark on
CPUs 8–15, separate from the measured CPUs 0–3 and their siblings.
Both builds rejected a substituted signature and matched all 67
observations. The test assumed availability and excluded execution.

| Median cost | Scan registry | Cache weights | Pairs improved |
| --- | ---: | ---: | ---: |
| Elapsed seconds | 63.952 | 57.650 | 4/4 |
| CPU seconds | 114.09 | 107.80 | 4/4 |
| Peak RSS, GB | 3.853 | 3.864 | 0/4 |

Elapsed time fell 9.9% and CPU time fell 5.5%. Peak RSS increased by
10.4 MB. Both columns measure C++ builds.

### Validator index and fast confirmation

Three experiments used the same 64 blocks and baseline binary as the
cached-weight build. Each used four alternating pairs, checked the
same 67 observations and rejected a substituted signature. Availability
was assumed and execution excluded. The table compares each candidate
with its own paired baseline. The measurements are on a shared GCP guest.

| C++ change | Elapsed s, before → after | CPU s, before → after | Peak GB, before → after | Wins, elapsed / CPU / peak |
| --- | ---: | ---: | ---: | ---: |
| [Denser key index](results/mainnet-16001410-density.jsonl) | 57.873 → 57.231 | 107.84 → 107.22 | 3.863 → 3.847 | 3 / 3 / 4 |
| [Fast confirmation](results/mainnet-16001410-confirm.jsonl) | 56.874 → 46.333 | 106.82 → 92.19 | 3.864 → 3.064 | 4 / 4 / 4 |
| [Both changes](results/mainnet-16001410-combined.jsonl) | 56.889 → 45.802 | 106.95 → 91.44 | 3.864 → 3.047 | 4 / 4 / 4 |

Together these changes cut median elapsed time by 19.5%, CPU time by
14.5% and peak RSS by 21.1%. These are comparisons against the prior
C++ build, separate from the Rattle block replay above.

Following [Lighthouse's validator key lookup](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/beacon_chain/src/block_verification.rs#L2271),
the sync committee verifier now checks whether the signer cache already
contains a validated point for the exact 48-byte public key. Up to eight
index probes are hints. A miss, sign mismatch or unusable index falls
back to the ordinary decoder and subgroup check. No signature checks are
skipped.

In [four further pairs](results/mainnet-16001410-keyreuse.jsonl) against
the combined build above, median elapsed time fell from 45.51 to 44.49 s
(2.2%) and CPU time from 91.12 to 88.86 s (2.5%). Both improved in all
four pairs. Median peak memory stayed near 3.047 GB. Only one pair used
less memory. Each run reproduced the same 67 observations. Both builds
rejected the substituted signature.

In a [separate sequential replay](results/mainnet-16002171-keyreuse-rattle.jsonl)
of 250 blocks on CPUs 0–7, C++ took 19.37 s and 694 MB versus 28.14 s
and 1,175 MB for Rattle v0.5.1. C++ used **79.47 CPU seconds versus
56.98**. All four pairs agreed on the direction of each difference.
Both programs rejected the substituted signature and wrote the same
state. This measures consensus replay from a saved checkpoint. The two
commands do not run fork choice across competing heads.

### Sharing balance pages between fork-choice states

[Prysm](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/state/state-native/setters_validator.go#L91-L104)
stores balance changes separately across state copies. In C++ a sync
reward now detaches only the affected pages of 256 balances. SSZ hashing
reads those pages directly. Epoch processing still creates a private
vector when it needs to update the whole registry.

In [four alternating pairs](results/mainnet-16001410-balances-paged.jsonl)
on CPUs 0–3 the 64-block fork-choice run used **35.7% less peak RSS**
(3.047 to 1.958 GB). Median elapsed time fell from 44.42 to 43.65 s
and CPU time from 88.87 to 88.27 s. All three improved in every pair.
Both C++ builds reproduced the same 67 observations and rejected the
altered signature. The run assumed availability and omitted execution.

In [250 signed blocks against Rattle](results/mainnet-16002171-balances-paged-rattle.jsonl)
on CPUs 0–7, the new C++ build finished in 19.19 s versus 28.04 s
(1.46×) with 694 versus 1,173 MB peak RSS. **Rattle used less CPU**
at 56.56 versus 79.00 CPU seconds. All four pairs agreed on each
outcome and the final state bytes matched. This is a sequential replay
with no competing branches.

The validator index allocates the smallest power of two that fits the
registry at its existing two-thirds occupancy limit. On this state the
change saves 16 MiB of buckets. Rotating the registry or switching key
types still resets the lookup table.

For fast confirmation, the client reuses at most two committee shuffles
from a matching pre-Izar head, following Lighthouse's shuffling cache.
It reads paged validators without flattening the checkpoint and keeps
a slashing bitmap alongside the exact balance amounts. The pruning test
compares observations against a second store with the shuffles removed.
During part of the confirmation-only comparison a native replay used CPUs 8–15, separate
from the measured CPUs 0–3 and their siblings.

### Reusing shuffles on direct children

On January 1, 2027, two C++ builds imported consecutive signed Fulu blocks
15,982,657 and 15,982,658. The second build retained up to two committee
shuffles for the next direct child. Both builds produced identical head and
state observations at all three slots, including the anchor. The run assumed
data availability and excluded execution validation.

Across [five alternating pairs](results/branch-fulu-two-8cpu-x86_64.jsonl)
after warmup, median elapsed time fell from 4.058 to 3.963 seconds (4/5 wins).
CPU time fell from 8.465 to 8.259 seconds (5/5). Median peak RSS increased
from 749.08 to 749.33 MB. These figures include process startup and state
loading on a shared GCP guest. They measure one change to fork choice.
To reproduce, use the Fulu command above with `--two-blocks --pairs 5` in
place of `--pairs 4`.

### Testing a larger signer cache

The [64-block experiment](results/mainnet-key-cache-trial-8cpu-x86_64.jsonl)
stored a further 48 bytes per decoded key. On a cache hit it compared
the original bytes with the current registry entry, avoiding a conversion
back to compressed form. It still checked every new or changed key with
blst. Both binaries rejected the altered signature and reproduced the
same final state. Across four alternating pairs on eight CPUs, median
CPU time fell from 68.49 to 67.44 seconds. Median wall time rose from
12.745 to 12.992 seconds despite three pair wins, and peak memory rose
from 588.60 to 619.49 MB in the median. We kept the smaller cache and
added [replacement and retry tests](../tests/unit.cpp).

## Light client verification

The regular C++ command beat the pinned [Ethrex verifier](RESULTS.md#signed-sepolia-updates-against-ethrex)
on elapsed time and CPU time. Ethrex used less memory. Each row below
shows medians from 24 paired GCP runs on the same CPUs. The inputs are
signed Sepolia files. The clients had to agree on both heads and reject
substituted signatures.

| Workload | CPUs | C++ ms | Ethrex ms | C++ speedup | Peak MB, C++ / Ethrex |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Advance finality 6,528 slots](results/ethrex-light-jan1-advance-1round-1cpu-x86_64.jsonl) | 1 | 60.79 | 135.33 | 2.23× | 12.41 / 2.72 |
| [Advance finality 6,528 slots](results/ethrex-light-jan1-advance-1round-8cpu-x86_64.jsonl) | 8 | 28.70 | 138.47 | 4.82× | 11.81 / 2.68 |
| [Same advance, compact C++](results/ethrex-light-compact-advance-1round-1cpu-x86_64.jsonl) | 1 | 55.15 | 136.09 | 2.47× | 5.76 / 2.68 |
| [Same advance, compact C++](results/ethrex-light-compact-advance-1round-8cpu-x86_64.jsonl) | 8 | 23.98 | 137.19 | 5.72× | 5.52 / 2.70 |
| [Same advance, file-only C++](results/ethrex-light-static-advance-1round-8cpu-x86_64.jsonl) | 8 | 21.43 | 136.15 | 6.35× | 2.33 / 2.81 |
| [Repeat the same signed heads eight times](results/ethrex-light-jan1-8round-8cpu-x86_64.jsonl) | 8 | 62.55 | 748.78 | 11.97× | 11.87 / 2.72 |
| [Advance rerun, regular C++](results/ethrex-light-sync-advance-1round-8cpu-x86_64.jsonl) | 8 | 29.40 | 135.47 | 4.61× | 11.96 / 2.75 |
| [Advance rerun, compact C++](results/ethrex-light-synccompact-advance-1round-8cpu-x86_64.jsonl) | 8 | 22.52 | 135.13 | 6.00× | 5.46 / 2.78 |
| [Advance, packed C++](results/ethrex-light-packed-advance-1round-1cpu-x86_64.jsonl) | 1 | 55.01 | 136.09 | 2.47× | 5.13 / 2.70 |
| [Advance, packed C++](results/ethrex-light-packed-advance-1round-8cpu-x86_64.jsonl) | 8 | 22.33 | 135.39 | 6.06× | 4.88 / 2.78 |

Across 288 additional pairs the two network-capable C++ builds used
less elapsed and CPU time but more peak memory than ethrex. On the
eight-CPU advance the median CPU times in milliseconds were 62.96 vs
137.68 for regular and 58.06 vs 137.28 for compact.

To narrow the memory gap, the [packed build](LIGHT-JSON.md) removes
unused sections and compresses relative relocations. In 48 direct pairs
against the same compact objects it reduced peak RSS every time.
Median peak fell from 5.86 to 5.14 MB on [one CPU](results/light-packed-vs-compact-1.jsonl)
and from 5.59 to 4.88 MB on [eight](results/light-packed-vs-compact-8.jsonl).
Elapsed time was mixed, moving from 55.40 to 54.65 ms and from 21.81 to
21.94 ms respectively. Ethrex still used less memory in every packed pair.

Deferring OpenSSL loading reduced peak RSS in all 48 finality advance
pairs against a fresh packed build. The [one-CPU comparison](results/light-lazy-vs-packed-1.jsonl)
went from 5.13 to 4.61 MB and 54.92 to 54.29 ms. The [eight-CPU comparison](results/light-lazy-vs-packed-8.jsonl)
went from 4.77 to 4.34 MB and 22.36 to 21.63 ms. Across the six new
[Ethrex comparisons](RESULTS.md#signed-sepolia-updates-against-ethrex),
C++ won on elapsed time and CPU time and lost on peak RSS in all 144
pairs. The [eight-CPU advance](results/ethrex-light-lazy-advance-1round-8cpu-x86_64.jsonl)
took 22.18 vs 137.83 ms and peaked at 4.37 vs 2.70 MB. These runs
exclude the cost of loading network libraries when a connection opens.

With [size optimization](results/ethrex-light-size-advance-1round-8cpu-x86_64.jsonl)
the same eight-CPU advance peaked at 3.77 vs 2.77 MB and took 23.66 vs
134.98 ms. Both network transports passed the fixture checks with these
flags. The regular `light-lazy` build remains faster on these files.

We then isolated two changes to the size build. Direct file reads reduced
median peak RSS from 4.12 to 4.04 MB on [one CPU](results/light-stdio-vs-size-1.jsonl)
and from 3.84 to 3.70 MB on [eight](results/light-stdio-vs-size-8.jsonl).
Time improved by 0.20 ms on one CPU and regressed by 0.09 ms on eight.

[Ethrex](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/crates/common/utils.rs)
and [Grandine](https://github.com/grandinetech/grandine/blob/22ffb10bd55688f8ccf75dbc4f19779a5bc39504/shuffling/src/lib.rs)
use available parallelism when sizing worker pools. The Linux C++ light
command now caps its pool at the number of CPUs in the calling thread's
affinity mask, up to 16. The Ethrex measurement adapter is unchanged.
On [one CPU](results/light-affinity-vs-stdio-1.jsonl) this took 54.23
versus 56.21 ms with 3.64 versus 4.12 MB peak RSS. On [eight CPUs](results/light-affinity-vs-stdio-8.jsonl)
it won 21 of 24 wall-time pairs at 19.07 versus 22.33 ms. Peak RSS
increased from 3.74 to 3.87 MB. Ethrex still used less memory in all
288 additional pairs against both builds.

[Ethrex hands the bootstrap committee to its store](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/src/light_client/sync.rs#L262-L301).
The C++ file reader now destroys its decoded bootstrap as soon as the
store owns the authenticated committee. On [eight CPUs](results/light-bootstrap-vs-affinity-8.jsonl),
median peak RSS fell from 3.87 to 3.62 MB, with lower peaks in 22 of
24 pairs. Elapsed time was nearly unchanged at 19.17 versus 19.12 ms.
On [one CPU](results/light-bootstrap-vs-affinity-1.jsonl), RSS rose from
3.62 to 3.66 MB and elapsed time fell from 54.17 to 54.08 ms. These
measurements include code layout and page residency effects. Ethrex
used less memory in all 144 comparisons against this build.

Following [Ethrex's borrowed update](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/src/light_client/sync.rs#L319-L438),
the verifier returns just the authenticated heads. The store copies an
update only when retaining it for a possible timeout. This avoids copying
512 public keys on immediate application. In direct finality advances,
the change did not reduce median elapsed time or peak RSS. On
[one CPU](results/light-borrow-vs-bootstrap-1.jsonl) time rose from
53.97 to 54.07 ms and peak RSS from 3.64 to 3.66 MB. On
[eight CPUs](results/light-borrow-vs-bootstrap-8.jsonl) time rose from
18.76 to 19.03 ms and peak RSS from 3.61 to 3.62 MB.

The advance checks three signed updates. It skips replay of intervening
blocks. The compact build keeps both transports and loads libcurl only
for HTTP. The repeated-head case reuses committee keys. The [static
file-only build](LIGHT-JSON.md#test-coverage) omits network support.
These results do not measure continuous full-node sync.

### Decoding sync committee keys

[Grandine's contiguous vector visitor](https://github.com/grandinetech/grandine/blob/22ffb10bd55688f8ccf75dbc4f19779a5bc39504/ssz/src/contiguous_vector.rs#L92-L115)
provided a way to reduce the memory used by the JSON tree. Each committee
key is now decoded into a contiguous buffer as it arrives. This releases
each hex string before the next key arrives. The decoder checks the
committee length and still rejects duplicate fields and malformed keys.

The [paired benchmark](../tests/compare_light_json.py) alternated the
previous and new decoders on GCP CPU 4. Both used the same benchmark
object and checked the same SSZ digest after every decode. The first
case uses the Ethrex Sepolia capture. The second repeats its two updates
64 times to fill a 128-update page and checks every decoded pair.
The repeated page measures parser load only. It does not model the
consensus validity of a sequence of updates.

| [Eight pairs per case](results/light-json-committee.jsonl) | Decodes per process after warmup | Median decode ms, old / new | Median peak MB, old / new |
| --- | ---: | ---: | ---: |
| Sepolia capture, 171,267 bytes | 200 | 2.274 / 2.039 | 7.02 / 6.76 |
| Repeated page, 7,244,466 bytes | 4 | 99.39 / 88.46 | 29.95 / 21.42 |

The new decoder used less time and peak memory in all 16 pairs. The
full page needed 28.5% less peak memory. Decode time excludes file I/O,
SSZ checks and signature verification. Peak RSS covers the entire
benchmark process, including the input and output buffers.

The memory gain depended on the input size. In direct signed finality
advances against the preceding C++ build on [one CPU](results/light-compactkeys-vs-borrow-1.jsonl),
median time fell from 54.14 to 53.82 ms, but peak RSS rose from 3.61 to
3.66 MB. On [eight CPUs](results/light-compactkeys-vs-borrow-8.jsonl),
median time fell from 18.78 to 18.64 ms and peak RSS from 3.61 to
3.59 MB. The new build won 17 of 24 elapsed time pairs on one CPU and
14 of 24 on eight. The [paired Ethrex measurements](RESULTS.md#signed-sepolia-updates-against-ethrex)
still show a memory deficit on these signed inputs.

### Light client link order

To reduce the RSS gap with Ethrex, the optional Linux
[`light-grouped` build](LIGHT-JSON.md) places file verification code
ahead of the transports. With identical objects, peak RSS fell in
47 of 48 paired finality advances. The next comparison enabled GCC
link-time optimization (LTO), following the
[Ethrex release profile](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/Cargo.toml#L71).
The resulting binary shrank from 2,401,344 to 2,159,904 bytes.

| Change | CPUs | Median elapsed ms | Median peak MB | Wins, time / RSS |
| --- | ---: | ---: | ---: | ---: |
| [Group verifier](results/light-grouped-vs-ungrouped-1.jsonl) | 1 | 54.21 → 54.41 | 3.65 → 3.38 | 8 / 24 |
| [Group verifier](results/light-grouped-vs-ungrouped-8.jsonl) | 8 | 18.90 → 19.12 | 3.62 → 3.34 | 11 / 23 |
| [Add LTO](results/light-lto-vs-grouped-1.jsonl) | 1 | 53.77 → 54.23 | 3.35 → 3.09 | 3 / 24 |
| [Add LTO](results/light-lto-vs-grouped-8.jsonl) | 8 | 18.61 → 19.11 | 3.31 → 3.03 | 1 / 24 |

Each row has 24 alternating pairs. Both changes traded higher median
elapsed time for lower peak RSS, so both remain optional.

## Beacon REST at mainnet genesis

The [server comparison](UPSTREAM-REST.md#compare-with-rattles-offline-server)
used warm snapshots of 21,063 validators and one sequential reader.
The first C++ encoder lost on all three median response times. After
adding a [bounded snapshot cache](REST.md), the C++ server used less
CPU and returned each response sooner, at the cost of more resident
memory. A [repeat with recent root lookups enabled](results/registry-genesis-history-rattle-8cpu-x86_64.jsonl)
measured 38.96 MB peak RSS for C++ and 18.39 MB for Rattle's offline
server. All 24 pairs matched the expected normalized JSON. The
[previous measurements](results/registry-genesis-current-rattle-8cpu-x86_64.jsonl)
used the same fixture. Rattle's example sleeps for 5 ms when idle, which
can affect wall time.

| Warm route | Wall ms, C++ / Rattle | Server CPU ms, C++ / Rattle | Wall wins |
| --- | ---: | ---: | ---: |
| Validators | 9.313 / 16.744 | 4.073 / 8.135 | 7/8 |
| Balances | 1.010 / 3.627 | 0.532 / 1.467 | 8/8 |
| Identities | 2.486 / 4.751 | 1.489 / 3.696 | 8/8 |

## C++ component measurements

These are earlier Linux x86-64 runs. Each row compares two C++ builds or
settings on the same input. Times are medians. The rows have different
workloads and cannot be added to estimate a slot budget.

| Workload | Comparison | Measured change | Boundary |
| --- | --- | --- | --- |
| [Orb fork choice](results/branch-blocks-x86_64.jsonl) | Before and after sharing registry rows and caching committee calculations | 17.644 → 13.521 s and 1,193.6 → 461.0 MiB peak RSS | 192 slots with pruning, 177 blocks and 176 envelopes. Assumed valid execution and available data. |
| [Orb individual votes](results/branch-singles-x86_64.jsonl) | Same two builds | 2,848.9 → 438.3 ms | Entire replay of 451 reconstructed votes, two blocks and two envelopes. |
| [KZG column verification](results/column-bench-x86_64.jsonl) | One → 16 columns per call | 115.490 → 27.594 ms | Four workers verifying the same 512 cells. Excludes fetching and setup. |
| [SSZ Snappy framing](results/wire-x86_64.jsonl) | Earlier → optimized framing | 852.67 → 69.15 ms | Encode, decode and compare 117,712,768 bytes in memory. Excludes network and consensus checks. |
| [Light client HTTP](results/light-transport-x86_64.json) | JSON → SSZ | 30.858 → 28.439 ms | Four loopback requests including verification on the Ethrex Sepolia capture. |
| [Light client polling](results/ethrex-poll-x86_64.jsonl) | Eight fresh processes → one session | 32 → 18 requests and 432,160 → 68,804 SSZ body bytes | Repeated signed heads. Excludes HTTP headers. Ethrex supplied fixtures for both light client tests. |

## What remains unmeasured across clients

| Area | Evidence in this checkout | Missing comparison |
| --- | --- | --- |
| Public mainnet sync | [96 signed blocks across two discovered peers](results/mainnet-15985120-native.json). The second peer also served finality. Both states matched Sigma Prime. HTTP supplied 5,504 columns. [Earlier attempts](LIBP2P.md#public-mainnet-observations) ended with zero chunks. | Time to an independent head with execution enabled, steady-state lag and recovery after peer loss. |
| Engine and restart | [39 Orb restarts](results/orb-12064-paired.jsonl) with eth-cpp covered 2,647 signed blocks and 159,872 sidecars. [Two attempts](ORBIT.md) needed another run after a timeout and an HTTP 500. The [mainnet archive](ENGINE-CHECKPOINT.md#derive-a-mainnet-execution-target) reached 24,575 and rejected a target outside its extension limit. | Mainnet execution sync, Engine latency distribution and recovery time under equivalent load. |
| Discovery and gossip | [Discovery queries](results/discovery-2026-12-30.json) returned signed records. [Four loopback replays](results/mainnet-15982658-mesh.jsonl) each delivered two signed proposals over one subscription through Yamux or Mplex. | Persistent peer retention, bandwidth, propagation delay and fork-choice latency under competing branches. |
| Beacon REST | [82 of 94 operations routed](BEACON-API-COVERAGE.md). [216 of 251 historical requests](UPSTREAM-REST.md) matched Nimbus or Lodestar expectations against Grandine genesis. | Equivalent endpoints at equal concurrency, requests per second, errors and p50/p95/p99 latency while syncing. |
| Validator duties | For Orb validator 45221 the [12,949 vote was absent](results/orb-missed-12949.json) and the [13,441 vote was included at 13,442](results/orb-included-13441.json). A [second next-block inclusion at 14,774](results/orb-included-14773.json) was verified through finalized slot 14,784. | Representative duty counts, inclusion delays, missed proposals and signing latency. These observations cannot establish a success rate. |
| Storage and pruning | [In-memory pruning](PRUNING.md) retained 60 of 178 entries after the 192-slot replay with identical terminal roots. [Offline retention](ARCHIVE-RETENTION.md) exports and replays a retained archive without deleting the source. | Disk growth per day, write amplification, compaction stalls, restart time and peak memory during stalled finality. |
| Conformance | [96,365 release cases and 1,587 supplemental checks](CONFORMANCE.md) passed. [Upstream fixtures](results/client-audit-76.txt) test selected compatibility cases. | Full upstream suites and equal-work timings for individual verification paths. Passing a fixture gives no speed ranking. |

For a node comparison, fix the checkpoint, fork, CPU quota, peer inputs,
execution backend, availability policy and request mix. Verify equivalent
outputs and rejection behavior before timing. Report cold start separately
from sustained operation and count failed requests and missed slots alongside
successful latency samples.
