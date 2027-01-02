# Verification and timings

See the [performance comparison](PERFORMANCE-COVERAGE.md) for CPU scaling,
memory, empty slots, signed replay, fork choice and gaps in live-node coverage.

The measurements below were taken on December 29 and 30, 2026. They cover state transition and signed block replay from an existing checkpoint. The separate framing and HTTP tests describe their input and timing boundaries. No timing here measures public peer sync, disk database compaction, validator production or a live execution client.

## Comparing client commands on eight CPUs

The same 64 signed mainnet blocks cover slots 15,982,593 to 15,982,656.
Each row compares two commands in alternating order on one GCP Linux x86-64
guest. Both commands had to reject a substituted proposer signature before
timing. Every run had to produce the same SSZ bytes as a saved public state.
Times include startup, loading, signature checks, state transitions and
output. The guests were shared. Compare the two times within a row.

| Workload and reference | C++ build | C++ median | Reference median | Faster C++ pairs |
| --- | --- | ---: | ---: | ---: |
| 64 mainnet blocks, [Rattle v0.5.1](results/mainnet-read-rattle-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | 11.916 s | 13.043 s | 6/6 |
| 64 mainnet blocks, [Prysm transition adapter](results/mainnet-read-prysm-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | 12.527 s | 73.765 s | 4/4 |
| 64 mainnet blocks, [Teku 26.12.1](results/mainnet-read-teku-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | 12.124 s | 132.113 s | 4/4 |
| 64 mainnet blocks, [Rattle v0.5.1](results/mainnet-current-rattle-8cpu-x86_64.jsonl) | `071070c1a067` | 15.034 s | 14.956 s | 1/4 |
| 32 signed Orb blocks, [Rattle v0.5.1](results/orb-read-rattle-8cpu-x86_64.jsonl) | `a518c7fd2b5a` | 0.553 s | 1.438 s | 8/8 |
| 64 mainnet blocks, [Rattle v0.5.1](#selecting-committee-members) | `a0e263f61e84` | 12.405 s | 12.860 s | 6/6 |
| 64 mainnet blocks, [Rattle v0.5.1](#streaming-mainnet-checkpoints) | `aea8e497ac98` | 12.744 s | 13.096 s | 10/12 |
| 64 mainnet blocks, [Prysm transition adapter](results/mainnet-committee-prysm-8cpu-x86_64.jsonl) | `a0e263f61e84` | 15.262 s | 74.256 s | 4/4 |
| 64 mainnet blocks, [Prysm transition adapter](#prysm-on-two-signed-mainnet-epochs) | `415e63ee0a34` | 14.591 s | 74.885 s | 4/4 |
| 64 mainnet blocks, [Teku 26.12.1](#teku-on-two-signed-mainnet-epochs) | `415e63ee0a34` | 17.003 s | 115.447 s | 4/4 |
| 32 signed Orb blocks, [Rattle v0.5.1](results/orb-13441-13472-committee-rattle-8pairs-8cpu-x86_64.jsonl) | `a0e263f61e84` | 0.698 s | 1.473 s | 8/8 |
| 32 signed Orb blocks, [Rattle v0.5.1](results/orb-13441-13472-pack-rattle-8pairs-8cpu-x86_64.jsonl) | `aea8e497ac98` | 0.691 s | 1.457 s | 8/8 |

The largest remaining cost in these comparisons is CPU time on mainnet.
The packed writer build (`aea8e497ac98`) used 64.94 versus 42.02 CPU seconds
against Rattle despite finishing 2.7% sooner by wall time. Peak resident
memory was 876.75 versus 1,152.58 MB.
On Orb both builds achieved 2.11× Rattle's replay throughput in their
respective runs. The newer build used 1.55 versus 1.85 CPU seconds and
38.23 versus 50.96 MB. Each comparison verified the signed envelopes,
checked rejection of a substituted XMSS signature and matched the public
state at slot 13,472. Earlier results with Rattle below include losses.

Prysm used a small adapter that checks the proposer before calling its
transition API. Teku includes Docker and JVM startup. See the separate
[single-block comparison](#signed-mainnet-block-15976033) for Nimbus and
Lighthouse. Live head sync and validator performance remain unmeasured.

### Reading the mainnet checkpoint

The beacon command reads the fixed SSZ section once, processes variable
fields in offset order and decodes validators in batches of 4,096. It
keeps the usual fork checks, canonical field decoding and registry bounds.
The other variable fields use one reusable buffer. Snappy inputs still
use the buffered decoder. The on-disk checkpoint format is unchanged.

The signed mainnet fixture grew from 2,428,440 to 2,428,443 validators.
At exact capacity the first new validator forced the vector to copy the
whole registry. The final reader leaves space for up to 4,096 new rows.
The [unit tests](../tests/unit.cpp) compare file and buffered decoding on
all ten forks and check rejected inputs, append behavior and state roots.

Each row below uses four alternating pairs on CPUs 0–7 with the same
pre-change binary `071070c1a067` as the reference. Values show the candidate
first. Load includes the initial state root and chain initialization.

| Signed mainnet replay | Load s | Wall s | CPU s | Peak MB | Wall wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Batch reads, exact capacity](results/mainnet-read-first-previous-8cpu-x86_64.jsonl) | 0.783 / 1.222 | 12.253 / 12.694 | 63.90 / 64.56 | 903.51 / 877.05 | 4/4 |
| [Batch reads with space for deposits](results/mainnet-read-previous-8cpu-x86_64.jsonl) | 0.808 / 1.303 | 12.039 / 12.906 | 64.13 / 64.99 | 588.34 / 876.74 | 4/4 |

The second change reduced peak memory by 32.9% and elapsed time by 6.7%
against its paired baseline. CPU time improved by only 1.3%. The earlier
trial with exact capacity also ran against Rattle on
[mainnet](results/mainnet-read-first-rattle-8cpu-x86_64.jsonl) and
[Orb](results/orb-read-first-rattle-8cpu-x86_64.jsonl). Its mainnet peak
memory regression is why that version was superseded.

An independent guest ran [eight empty-epoch pairs](results/mainnet-read-8cpu-x86_64.jsonl)
from the same starting state at 15,982,592 without saving state. The
synthetic block and state roots matched in warm-up and each pair. Peak
RSS fell from 794.51 to 490.59 MB, compared with an increase from 794.48
to 821.16 MB in the [first trial](results/mainnet-read-first-8cpu-x86_64.jsonl).
The guest was shared and baseline timing varied considerably between runs.

```sh
taskset -c 0-7 python3 -B tools/compare-epoch.py build/beacon "$previous" "$config" "$state" 15982624 --threads 8 --pairs 8
```

### Selecting committee members

C++ now selects attesters directly from the epoch's committee slices. It
also borrows the sync committee's keys and reserves space for participants
using the vote count. This follows the selection strategy in the
[Ethrex light client](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/src/light_client/sync.rs).
The comparison uses the same 64 signed mainnet blocks and output checks as above.

| Reference | C++ / reference wall time | C++ / reference CPU seconds | C++ / reference peak MB | Wall wins |
| --- | ---: | ---: | ---: | ---: |
| [Previous C++](results/mainnet-committee-previous-8cpu-x86_64.jsonl) | 12.369 / 12.445 s | 64.15 / 64.44 | 877.11 / 876.83 | 3/4 |
| [Rattle v0.5.1](results/mainnet-committee-rattle-6pairs-8cpu-x86_64.jsonl) | 12.405 / 12.860 s | 64.41 / 41.63 | 876.99 / 1,155.84 | 6/6 |

The difference from the previous C++ build is small at 0.6% of wall time,
with slightly higher peak memory in all four pairs. On the Rattle comparison
the C++ process finished 3.5% sooner and used 24.1% less peak memory, but
spent 54.7% more CPU time. Rattle used less CPU in every pair. These are
medians of fresh processes. The runs do not measure full network sync.

## Signed finality on Fulu mainnet

### Resuming after an update below the participation threshold

The original follower stopped on a proof below the two-thirds threshold.
Its last signed checkpoint at 15,984,480 was intact. Both the old and new
decoder reproduced its state root and the last verified block root, and
the canonical finalized header agreed. The new follower restarted from a
copy, keeping the original checkpoint untouched.

The [restart record](results/mainnet-15984576-watch.json) covers the next
96 slots through 15,984,576. The client verified a finality proof with
508 of 512 participants at signature slot 15,984,654. Across 85 blocks
with blobs it checked 5,440 column sidecars and 43,904 cell proofs.
The saved state matched the independent
[Sigma Prime state](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/15984576)
byte for byte. PublicNode supplied blocks, proofs and columns. Execution
was disabled. The [loopback test](SIGNED-FINALITY.md#tests) separately
exercises a below-threshold update followed by a valid one.

### Resuming after a zero-vote update

The next process stopped when the provider returned a zero-vote update.
The last verified state at 15,984,608 still matched both its canonical
header and the independent Sigma Prime download. The patched watcher now
discards the entire update and waits for another proof, with no block
requests or publication for the rejected poll. One-shot verification
continues to reject it. A regression test reproduces the old exit and
checks the saved bytes before and after an intervening valid proof.

After [restarting at 15,984,608](results/mainnet-15984672-watch.json),
the new binary verified 508 of 512 participants for 15,984,640 and 501
for 15,984,672. The two advances checked 3,840 sidecars and 34,112 cell
proofs across 60 blob-bearing blocks. The output matched
[Sigma Prime at 15,984,672](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/15984672)
byte for byte. PublicNode supplied proofs, blocks and columns. The mainnet
execution client was still disconnected.

The same process continued through [15,984,864](results/mainnet-15984864-watch.json)
without another restart. Across the full 256-slot interval it verified eight
finality advances, 15,040 column sidecars and 155,008 cell proofs for 2,422
blobs in 235 blocks. The final proof had 505 of 512 participants at signature
slot 15,984,929. A copy of the saved SSZ matched
[Sigma Prime at 15,984,864](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/15984864)
byte for byte. This checks finalized consensus and data availability.
Independent fork-choice head sync and mainnet Engine validation remain open.

### Initial checkpoints

On December 30, 2026 a Linux x86-64 guest started at the trusted state
for slot 15,982,592 and ran [signed finality follow](SIGNED-FINALITY.md)
with 64 mandatory columns. The client verified both updates against
committees from the corresponding local checkpoint. PublicNode supplied
SSZ proofs, blocks and sidecars. Both saved states matched independent
[SigP finalized state downloads](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/finalized)
byte for byte. See the [run record](results/mainnet-15982688-finality.json)
for the state, executable, setup and archive manifest digests.

| Start slot | Finalized target | Signature slot | Participants | Blocks | Sidecars | Cell proofs |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 15,982,592 | 15,982,656 | 15,982,743 | 508/512 | 64 | 3,520 | 25,408 |
| 15,982,656 | 15,982,688 | 15,982,755 | 508/512 | 32 | 1,792 | 14,656 |

Between these advances, a fresh process checked an update signed at
15,982,752 with 507 participants. It returned the same state at 15,982,656
without applying another block. A restart using the saved checkpoint then
verified the second range. Across both ranges, the archive contained 83
blob-bearing blocks with 626 blobs. The execution Engine was disabled.
These checks establish the signed finalized targets under the trusted
committee assumptions. They do not cover live head selection.

The continuous follower then started from the checked state at 15,982,688.
It verified 508 participants for slot 15,982,720 and 507 for 15,982,752,
with signature slots 15,982,785 and 15,982,817 respectively. The two
advances added 3,520 sidecars and 27,648 cell proofs. The saved state at
15,982,752 matched a fresh SigP download byte for byte. Both files had
SHA-256 `fd67e6562d56eccc58f294b5db9a904d9675c0f156d2727f879eca0fe7dc7a3d`.
Their state root was `0x6000519dae18fb025b25190662d1ba0c15764aa7853ed1c6c60be8f8463a66b2`.

## Native mainnet blocks and signed finality

On December 30 a [native libp2p requester](LIBP2P.md#public-mainnet-observations) fetched two consecutive ranges from one authenticated public peer. Starting from a trusted post-block state, each process derived its target from a sync committee proof. PublicNode served the proofs and selected columns over HTTPS. Each process negotiated Status and downloaded signed blocks over TCP. The second process restarted from the first checkpoint.

| Start | Target | Signature slot | Participants | Signed blocks | Verified sidecars |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 15,983,360 | 15,983,392 | 15,983,472 | 508/512 | 32 | 1,664 |
| 15,983,392 | 15,983,424 | 15,983,506 | 508/512 | 32 | 1,728 |

Both saved files matched an HTTPS-only follower byte for byte. That follower used the same provider with different signed updates. The [run record](results/mainnet-15983424-native.json) includes the signature slots, roots, file hashes and two failed attempts to obtain both proofs and blocks on the same native connection. These tests cover finalized replay and checkpoint restart. Execution validation, independent live head selection and peer-only data availability remain open.

## Fulu mainnet with verified columns

On December 30, 2026 the Linux x86-64 follower at `40a2fa5` resumed from
the trusted state at slot 15,982,464. It fetched signed blocks and columns
by root from [PublicNode](https://ethereum-beacon-api.publicnode.com).
The first range contained 63 blocks and one missed slot, 15,982,506.
For each blob-bearing block it required indices 0 through 63 and verified
the sidecars and KZG cell proofs before advancing. The [run record](results/mainnet-15982528-columns.json)
includes the binary, setup and state digests.

| End slot | Blob-bearing blocks | Blobs | Sidecars | Cell proofs | SHA-256 of uncompressed BeaconState |
| ---: | ---: | ---: | ---: | ---: | --- |
| 15,982,528 | 52 | 402 | 3,328 | 25,728 | `cb4d58c4b7650f6e02eead89cfbda5afa953e1a3d2f917765562f76e8c74974b` |
| 15,982,592 after restart | 52 | 383 | 3,328 | 24,512 | `202f5c60755eb4d15a3c6e54c21996d4717f3e783edba4a7b77f41cbb57bb579` |

The first output was byte-identical to the earlier signed replay without
columns. A fresh process started at 15,982,528 with the same column policy
and advanced through 15,982,560 to 15,982,592. Counts in the second row
cover only new blocks. Both outputs and the initial state matched
separate [SigP finalized downloads](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/finalized)
byte for byte.

For the first range we also checked the archived parent links, SSZ headers,
commitment lists and indices against the signed blocks. The archive digest
hashes a SHA-256 file list beginning with `manifest.tsv` and continuing in
slot order with each block followed by its column file when present. Each line uses
lowercase hex, two spaces, a path relative to the range and LF.

These are [single-source retrieval checks](COLUMN-SYNC.md#check-columns-during-follow).
The API supplied the finalized targets. The run did not validate execution,
select an independent head or measure network-wide availability.

## Fulu mainnet restart and registry memory

On December 30 a Linux x86-64 GCP guest started at slot 15,982,368 from the
[SigP finalized state](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/finalized).
Its computed state and block roots matched the canonical, nonoptimistic
[PublicNode header](https://ethereum-beacon-api.publicnode.com/eth/v1/beacon/headers/15982368).
The C++ follower requested ancestry by root from PublicNode, verified the
signed blocks and saved slot 15,982,400. A fresh process verified that
checkpoint against the header and resumed through slots 15,982,432 and
15,982,464. Both saved states below matched separate SigP downloads byte
for byte. Public endpoints rotate and can prune historical states.

| Slot | SHA-256 of uncompressed BeaconState |
| ---: | --- |
| 15,982,400 | `caa852fa33471f27b6254fdecc90ec9cbaba6bf0655342b334066a7f6e8c2b04` |
| 15,982,464 | `c3ebb1e502d09904d997cd722d912bf59730c779e30da5eae21457da85df6bf7` |

This checks signed consensus transitions to an API-selected finalized
target. The run trusted its initial state and used neither an execution
Engine nor data column verification. It does not establish independent
head selection, full mainnet sync or execution validity.

The baseline preceded the registry pass changes. The candidate also
included the read-only Engine checkpoint command and range-peer selection,
neither of which ran in the timed commands. Both binaries and the input
state are identified by SHA-256 in the raw files. We alternated four pairs
on a shared Linux VM with six workers. The process timer includes loading
the state and writing the resulting checkpoint. Hashing the saved output
for comparison was outside that timer.

| Median | Baseline | Candidate |
| --- | ---: | ---: |
| [32 signed blocks](results/registry-replay-x86_64.jsonl), wall time | 15.667 s | 15.962 s |
| Same replay, transition time | 14.620 s | 14.619 s |
| Same replay, peak resident memory | 780.53 MB | 758.53 MB |
| [32 empty slots](results/registry-epoch-x86_64.jsonl), transition time | 702.2 ms | 676.1 ms |

Every signed replay reproduced the exact state at slot 15,982,400. The
candidate used less peak memory in all four pairs. Median signed replay
wall time rose 1.9%. The signed timings establish no speed advantage.

### Same signed range against eth-cl-rattle

In a separate [four-pair comparison](results/mainnet-15982400-rattle-x86_64.jsonl)
the C++ executable built from `40a2fa5` and the installed Linux x86-64
eth-cl-rattle v0.5.1 release each replayed the same 32 signed blocks
with six threads. The release identifies its source as
[`73c0591`](https://github.com/alt-research/eth-cl-rattle/tree/73c0591eb4f3be4b65a7d4bb8b6004fd266d7560).
All eight outputs matched the independently downloaded slot 15,982,400 state.

| Median | C++ | Rattle 0.5.1 |
| --- | ---: | ---: |
| Full process | 21.539 s | 17.632 s |
| CPU time | 87.464 s | 43.940 s |
| Peak resident memory | 758.21 MB | 1,112.39 MB |

C++ used 31.8% less peak memory and took 22.2% more wall time. The VM
was shared and load varied. Compare within these alternating pairs, not
against wall times from the earlier C++ build comparison. The input is
one Fulu epoch, and the installed Rattle release differs from the Cargo
reference used in other tables.

As an untimed control, both clients returned status 1 and reported a
signature error when the first signature byte of the first block was
changed. C++ created no output file. Rattle wrote a state at slot
15,982,369 with the original block root. Its SHA-256 matched the C++
empty-slot transition to 15,982,369. Neither client accepted the
altered block. Check the process exit code before using a saved state.

A [repeat with C++ revision `a6800cb`](results/mainnet-15982400-a6800cb-x86_64.jsonl)
used the same range, reference executable, input and expected digests,
six threads and four alternating pairs. All eight states matched. The two
executables again rejected the altered signature in an untimed control.
The shared guest had a different load during the repeat.

| Median | C++ a6800cb | Rattle 0.5.1 |
| --- | ---: | ---: |
| Full process | 13.354 s | 12.008 s |
| CPU time | 59.074 s | 31.149 s |
| Peak resident memory | 758.90 MB | 1,121.38 MB |

In every pair C++ used less peak memory and Rattle used less wall and CPU
time. The C++ medians were 32.3% lower for memory and 11.2% higher for wall
time. These timings do not isolate a change between C++ revisions.

### Two signed mainnet epochs

On December 30, [four alternating pairs](results/mainnet-15982656-6c1fe21-x86_64.jsonl)
ran on a shared GCP x86-64 guest with six threads. Both clients started at
15,982,592 and replayed the same 64 signed blocks through 15,982,656. Each
rejected an altered proposer signature before timing. All eight output states
matched the independent SigP download. These runs exclude the Engine, column
checks and network downloads.

| Median | C++ 6c1fe21 | Rattle 0.5.1 |
| --- | ---: | ---: |
| Full process | 15.980 s | 14.737 s |
| CPU time | 63.700 s | 34.961 s |
| Peak resident memory | 875.63 MB | 1,145.31 MB |

C++ used 23.5% less peak memory and took 8.4% longer by wall time.
Rattle finished faster in all four pairs. Memory favored C++ in all four.

## Encoding fixed-width SSZ containers

The writer now uses the existing layout calculation to reserve the full
size when starting a fixed-width container in an empty buffer. Appends to
nonempty buffers retain geometric growth. On December 30, a shared GCP
Linux x86-64 guest ran the [same driver](../tests/ssz_encode_bench.cpp)
against the headers from `096f834` and the updated headers. Only
`cl/ssz.hpp` differed. Both builds used GCC 13.3.0 and `-O3`.

| Object | Bytes | Previous ns | Updated ns |
| --- | ---: | ---: | ---: |
| Fulu single attestation | 240 | 208.79 | 83.93 |
| Fulu proposer slashing | 416 | 219.66 | 77.16 |
| Fulu signed header | 208 | 167.43 | 50.65 |
| Fulu signed BLS change | 172 | 113.35 | 42.06 |
| Izar single attestation | 2,408 | 260.79 | 133.18 |
| Izar signed header | 2,376 | 218.04 | 101.95 |

Each value is the median time per encoding across [12 paired runs](results/ssz-encode-x86_64.jsonl)
with alternating process order. Each process warmed up with 500 encodings
per object and timed 150,000 more, including buffer allocation, a rotating
byte read and destruction. The driver decoded a deterministic byte pattern,
checked the full encoding before and after timing, and checked the sum of
sampled bytes. The measurement covers serialization of these six objects
only. It excludes signature verification and does not compare clients.

To reproduce from the updated checkout with blst headers available, run

```sh
mkdir -p build/ssz-previous
git archive 096f834 -- include | tar xf - -C build/ssz-previous
g++ -std=c++20 -O3 -g0 -Wall -Wextra -Ibuild/ssz-previous/include -I.deps/blst/bindings tests/ssz_encode_bench.cpp -o build/ssz-baseline
g++ -std=c++20 -O3 -g0 -Wall -Wextra -Iinclude -I.deps/blst/bindings tests/ssz_encode_bench.cpp -o build/ssz-candidate
python3 -B tests/ssz_encode_bench.py build/ssz-baseline build/ssz-candidate
```

## Batching offline branch checks

The [Deneb and Electra test driver](BRANCH-BLOB-GOSSIP.md#reproduce-the-checks) ran twice in each mode, reversing order for the second pair. Each run used two workers. We compared `--single` to [batch mode](BRANCH-BATCH.md) on the same binary and pinned fixtures. The timer covers the whole Python command, including process launches, proof checks, and additional protocol and isolation tests in batch mode. Each host used the same test revision in both modes, before the two competing-child cases were added.

| Host and raw runs | Fresh processes, median | Batch, median | Ratio |
| --- | ---: | ---: | ---: |
| [M3 Pro](results/batch-blob-arm64.jsonl) | 95.421 s | 6.108 s | 15.62× |
| [Linux x86-64 VM](results/batch-blob-x86_64.jsonl) | 133.459 s | 7.216 s | 18.49× |

The improvement comes from amortizing KZG setup across independent tests. It measures the time to run this suite. These numbers give no estimate of network sync speed or relative performance against other clients.

## Signed Sepolia updates against Ethrex

The January 1 network-capable C++ `light` command finished the signed
sequence in **60.53 ms on one CPU and 27.69 ms on eight**. The paired
[Ethrex verifier](../tools/ethrex-light/README.md) took 135.21 and
135.76 ms. C++ also used less CPU time, but the regular command used
over four times the peak memory. The static file-only build brought
median peak RSS down to 2.33–2.59 MB on both GCP guests. Its one-CPU
memory advantage on the second guest was small and inconsistent across
individual trials.

Both commands read the same signed Sepolia Gloas JSON files from disk.
Each process initialized a store from a trusted bootstrap, processed one
full update and then one or eight pairs of optimistic and finality
updates. The eight-round case repeats the same two signed heads. It
measures reuse of the checked committee within a process. C++ still
checks every aggregate signature. Each output had to match the finalized
slot 11,393,472 and optimistic slot 11,393,552, including the block,
state and execution hashes. Each client had to reject three substituted
signatures, including substitutions in the final round.

The 34 advance rows start from the [earlier proven committee](../tests/ethrex_finality.py)
at slot 11,386,944. The last update must move the finalized head to
11,393,472. The January 1 command took 60.79 / 135.33 ms on one CPU
and 28.70 / 138.47 ms on eight, in C++ / Ethrex order. The other rows
start at the published finalized header and only advance the optimistic
head. Across all 2,736 pairs, C++ finished sooner and used less CPU time.
Ethrex used less peak memory by median in all 12 grouped and LTO rows.
In the eight-CPU finality advance, [link-time optimization](PERFORMANCE-COVERAGE.md#light-client-link-order)
reduced the C++ median to 3.05 MB against Ethrex's 2.72 MB.

Each row reports medians in C++ / Ethrex order after four warm-up pairs.
The 24 measured pairs alternated launch order on the same logical CPUs.
Speedup divides Ethrex elapsed time by C++ elapsed time. The three win
counts give the number of pairs with lower C++ elapsed time, CPU time
and peak RSS, respectively. The [Linux launcher](../tests/measure_child.c)
times fork through exit and measures child resources with `wait4`.
An earlier Python launcher included the driver's resident pages in the
memory samples. The table uses only the native launcher.

| C++ build | CPUs | Rounds | Elapsed ms | Speedup | CPU ms | Peak MB | C++ wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [lto](results/ethrex-light-lto-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.46 / 137.44 | 2.48× | 55.22 / 136.53 | 3.09 / 2.74 | 24 / 24 / 0 |
| [lto](results/ethrex-light-lto-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.44 / 135.93 | 6.99× | 56.88 / 138.05 | 3.04 / 2.68 | 24 / 24 / 1 |
| [lto](results/ethrex-light-lto-8round-1cpu-x86_64.jsonl) | 1 | 8 | 88.95 / 750.94 | 8.44× | 88.71 / 750.40 | 3.07 / 2.77 | 24 / 24 / 0 |
| [lto](results/ethrex-light-lto-8round-8cpu-x86_64.jsonl) | 8 | 8 | 53.53 / 746.59 | 13.95× | 91.43 / 754.29 | 3.01 / 2.70 | 24 / 24 / 0 |
| [lto-advance](results/ethrex-light-lto-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.05 / 136.92 | 2.49× | 54.83 / 136.62 | 3.10 / 2.78 | 24 / 24 / 0 |
| [lto-advance](results/ethrex-light-lto-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.58 / 137.42 | 7.02× | 57.41 / 139.50 | 3.05 / 2.72 | 24 / 24 / 0 |
| [grouped](results/ethrex-light-grouped-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.38 / 136.23 | 2.51× | 54.13 / 135.94 | 3.38 / 2.75 | 24 / 24 / 0 |
| [grouped](results/ethrex-light-grouped-1round-8cpu-x86_64.jsonl) | 8 | 1 | 18.96 / 135.49 | 7.15× | 56.47 / 137.65 | 3.32 / 2.65 | 24 / 24 / 0 |
| [grouped](results/ethrex-light-grouped-8round-1cpu-x86_64.jsonl) | 1 | 8 | 87.77 / 754.02 | 8.59× | 87.52 / 753.48 | 3.37 / 2.68 | 24 / 24 / 0 |
| [grouped](results/ethrex-light-grouped-8round-8cpu-x86_64.jsonl) | 8 | 8 | 53.14 / 740.76 | 13.94× | 90.80 / 748.32 | 3.31 / 2.78 | 24 / 24 / 0 |
| [grouped-advance](results/ethrex-light-grouped-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.12 / 135.46 | 2.50× | 53.90 / 135.15 | 3.39 / 2.77 | 24 / 24 / 0 |
| [grouped-advance](results/ethrex-light-grouped-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 18.98 / 135.63 | 7.15× | 56.60 / 137.66 | 3.34 / 2.75 | 24 / 24 / 0 |
| [compactkeys](results/ethrex-light-compactkeys-1round-1cpu-x86_64.jsonl) | 1 | 1 | 53.76 / 135.26 | 2.52× | 53.53 / 135.00 | 3.67 / 2.78 | 24 / 24 / 0 |
| [compactkeys](results/ethrex-light-compactkeys-1round-8cpu-x86_64.jsonl) | 8 | 1 | 18.91 / 135.74 | 7.18× | 56.23 / 137.87 | 3.64 / 2.74 | 24 / 24 / 0 |
| [compactkeys](results/ethrex-light-compactkeys-8round-1cpu-x86_64.jsonl) | 1 | 8 | 88.89 / 750.95 | 8.45× | 88.17 / 750.43 | 3.67 / 2.69 | 24 / 24 / 0 |
| [compactkeys](results/ethrex-light-compactkeys-8round-8cpu-x86_64.jsonl) | 8 | 8 | 52.89 / 746.11 | 14.11× | 90.47 / 753.61 | 3.64 / 2.72 | 24 / 24 / 0 |
| [compactkeys-advance](results/ethrex-light-compactkeys-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 53.69 / 135.34 | 2.52× | 53.47 / 135.05 | 3.67 / 2.68 | 24 / 24 / 0 |
| [compactkeys-advance](results/ethrex-light-compactkeys-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.02 / 137.74 | 7.24× | 56.49 / 139.76 | 3.60 / 2.68 | 24 / 24 / 0 |
| [borrow](results/ethrex-light-borrow-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.44 / 135.57 | 2.49× | 54.23 / 135.28 | 3.65 / 2.68 | 24 / 24 / 0 |
| [borrow](results/ethrex-light-borrow-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.16 / 135.30 | 7.06× | 56.55 / 137.36 | 3.60 / 2.74 | 24 / 24 / 0 |
| [borrow](results/ethrex-light-borrow-8round-1cpu-x86_64.jsonl) | 1 | 8 | 87.87 / 746.23 | 8.49× | 87.64 / 745.22 | 3.61 / 2.68 | 24 / 24 / 0 |
| [borrow](results/ethrex-light-borrow-8round-8cpu-x86_64.jsonl) | 8 | 8 | 53.05 / 746.17 | 14.07× | 90.73 / 752.15 | 3.47 / 2.70 | 24 / 24 / 0 |
| [borrow-advance](results/ethrex-light-borrow-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.45 / 135.63 | 2.49× | 54.23 / 135.34 | 3.62 / 2.79 | 24 / 24 / 0 |
| [borrow-advance](results/ethrex-light-borrow-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.07 / 137.03 | 7.18× | 56.64 / 139.11 | 3.59 / 2.75 | 24 / 24 / 0 |
| [bootstrap](results/ethrex-light-bootstrap-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.01 / 135.14 | 2.50× | 53.78 / 134.83 | 3.65 / 2.73 | 24 / 24 / 0 |
| [bootstrap](results/ethrex-light-bootstrap-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.12 / 135.86 | 7.11× | 56.66 / 137.92 | 3.60 / 2.78 | 24 / 24 / 0 |
| [bootstrap](results/ethrex-light-bootstrap-8round-1cpu-x86_64.jsonl) | 1 | 8 | 87.56 / 745.53 | 8.51× | 87.32 / 744.97 | 3.66 / 2.77 | 24 / 24 / 0 |
| [bootstrap](results/ethrex-light-bootstrap-8round-8cpu-x86_64.jsonl) | 8 | 8 | 52.71 / 741.56 | 14.07× | 90.22 / 749.04 | 3.60 / 2.73 | 24 / 24 / 0 |
| [bootstrap-advance](results/ethrex-light-bootstrap-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.16 / 135.80 | 2.51× | 53.94 / 135.54 | 3.62 / 2.68 | 24 / 24 / 0 |
| [bootstrap-advance](results/ethrex-light-bootstrap-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.34 / 137.30 | 7.10× | 57.15 / 139.43 | 3.61 / 2.72 | 24 / 24 / 0 |
| [affinity](results/ethrex-light-affinity-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.01 / 134.88 | 2.50× | 53.80 / 134.63 | 3.64 / 2.68 | 24 / 24 / 0 |
| [affinity](results/ethrex-light-affinity-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.38 / 136.73 | 7.06× | 56.92 / 138.88 | 3.86 / 2.68 | 24 / 24 / 0 |
| [affinity](results/ethrex-light-affinity-8round-1cpu-x86_64.jsonl) | 1 | 8 | 88.70 / 753.01 | 8.49× | 88.47 / 752.56 | 3.67 / 2.70 | 24 / 24 / 0 |
| [affinity](results/ethrex-light-affinity-8round-8cpu-x86_64.jsonl) | 8 | 8 | 53.59 / 748.86 | 13.97× | 92.25 / 755.80 | 3.84 / 2.72 | 24 / 24 / 0 |
| [affinity-advance](results/ethrex-light-affinity-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.14 / 135.05 | 2.49× | 53.90 / 134.76 | 3.64 / 2.68 | 24 / 24 / 0 |
| [affinity-advance](results/ethrex-light-affinity-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 19.36 / 135.96 | 7.02× | 57.02 / 138.12 | 3.87 / 2.68 | 24 / 24 / 0 |
| [stdio](results/ethrex-light-stdio-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.28 / 135.26 | 2.45× | 54.98 / 134.95 | 4.13 / 2.67 | 24 / 24 / 0 |
| [stdio](results/ethrex-light-stdio-1round-8cpu-x86_64.jsonl) | 8 | 1 | 23.26 / 135.98 | 5.84× | 59.04 / 138.13 | 3.71 / 2.70 | 24 / 24 / 0 |
| [stdio](results/ethrex-light-stdio-8round-1cpu-x86_64.jsonl) | 1 | 8 | 89.08 / 744.75 | 8.36× | 88.77 / 744.10 | 4.09 / 2.70 | 24 / 24 / 0 |
| [stdio](results/ethrex-light-stdio-8round-8cpu-x86_64.jsonl) | 8 | 8 | 60.17 / 746.57 | 12.41× | 93.59 / 754.30 | 3.81 / 2.72 | 24 / 24 / 0 |
| [stdio-advance](results/ethrex-light-stdio-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 56.07 / 136.22 | 2.43× | 55.78 / 135.88 | 4.11 / 2.78 | 24 / 24 / 0 |
| [stdio-advance](results/ethrex-light-stdio-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 23.39 / 136.08 | 5.82× | 59.04 / 138.20 | 3.83 / 2.70 | 24 / 24 / 0 |
| [size](results/ethrex-light-size-1round-1cpu-x86_64.jsonl) | 1 | 1 | 56.20 / 135.37 | 2.41× | 55.91 / 135.05 | 4.12 / 2.78 | 24 / 24 / 0 |
| [size](results/ethrex-light-size-1round-8cpu-x86_64.jsonl) | 8 | 1 | 23.39 / 136.65 | 5.84× | 59.21 / 138.71 | 3.69 / 2.70 | 24 / 24 / 0 |
| [size](results/ethrex-light-size-8round-1cpu-x86_64.jsonl) | 1 | 8 | 89.90 / 747.22 | 8.31× | 89.58 / 746.40 | 4.09 / 2.74 | 24 / 24 / 0 |
| [size](results/ethrex-light-size-8round-8cpu-x86_64.jsonl) | 8 | 8 | 57.96 / 747.64 | 12.90× | 92.89 / 755.22 | 3.65 / 2.68 | 24 / 24 / 0 |
| [size-advance](results/ethrex-light-size-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 56.31 / 137.10 | 2.43× | 55.99 / 136.81 | 4.12 / 2.77 | 24 / 24 / 0 |
| [size-advance](results/ethrex-light-size-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 23.66 / 134.98 | 5.70× | 58.50 / 137.04 | 3.77 / 2.77 | 24 / 24 / 0 |
| [lazy](results/ethrex-light-lazy-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.94 / 137.68 | 2.51× | 54.66 / 137.40 | 4.62 / 2.72 | 24 / 24 / 0 |
| [lazy](results/ethrex-light-lazy-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.50 / 137.30 | 6.10× | 57.42 / 139.54 | 4.35 / 2.78 | 24 / 24 / 0 |
| [lazy](results/ethrex-light-lazy-8round-1cpu-x86_64.jsonl) | 1 | 8 | 87.97 / 765.82 | 8.71× | 87.61 / 763.17 | 4.59 / 2.78 | 24 / 24 / 0 |
| [lazy](results/ethrex-light-lazy-8round-8cpu-x86_64.jsonl) | 8 | 8 | 55.74 / 742.93 | 13.33× | 91.52 / 750.46 | 4.32 / 2.68 | 24 / 24 / 0 |
| [lazy-advance](results/ethrex-light-lazy-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.33 / 135.96 | 2.50× | 54.00 / 135.67 | 4.62 / 2.78 | 24 / 24 / 0 |
| [lazy-advance](results/ethrex-light-lazy-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.18 / 137.83 | 6.21× | 59.12 / 139.91 | 4.37 / 2.70 | 24 / 24 / 0 |
| [initial](results/ethrex-light-1round-1cpu-x86_64.jsonl) | 1 | 1 | 62.65 / 136.80 | 2.18× | 62.25 / 136.47 | 12.40 / 2.75 | 24 / 24 / 0 |
| [initial](results/ethrex-light-1round-8cpu-x86_64.jsonl) | 8 | 1 | 37.30 / 163.88 | 4.39× | 82.46 / 166.13 | 11.98 / 2.68 | 24 / 24 / 0 |
| [initial](results/ethrex-light-8round-1cpu-x86_64.jsonl) | 1 | 8 | 94.87 / 745.65 | 7.86× | 94.54 / 745.22 | 12.47 / 2.68 | 24 / 24 / 0 |
| [initial](results/ethrex-light-8round-8cpu-x86_64.jsonl) | 8 | 8 | 67.61 / 763.08 | 11.29× | 105.64 / 770.45 | 12.10 / 2.68 | 24 / 24 / 0 |
| [current](results/ethrex-light-current-1round-1cpu-x86_64.jsonl) | 1 | 1 | 61.66 / 135.90 | 2.20× | 61.32 / 135.47 | 12.34 / 2.80 | 24 / 24 / 0 |
| [current](results/ethrex-light-current-1round-8cpu-x86_64.jsonl) | 8 | 1 | 38.48 / 139.99 | 3.64× | 79.01 / 142.13 | 11.77 / 2.76 | 24 / 24 / 0 |
| [current](results/ethrex-light-current-8round-1cpu-x86_64.jsonl) | 1 | 8 | 95.98 / 756.34 | 7.88× | 95.61 / 755.94 | 12.37 / 2.84 | 24 / 24 / 0 |
| [current](results/ethrex-light-current-8round-8cpu-x86_64.jsonl) | 8 | 8 | 66.67 / 749.66 | 11.24× | 101.06 / 757.21 | 11.76 / 2.68 | 24 / 24 / 0 |
| [offline](results/ethrex-light-offline-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.87 / 136.69 | 2.45× | 55.53 / 136.39 | 3.57 / 2.83 | 24 / 24 / 0 |
| [offline](results/ethrex-light-offline-1round-8cpu-x86_64.jsonl) | 8 | 1 | 21.94 / 136.01 | 6.20× | 59.18 / 138.15 | 3.17 / 2.83 | 24 / 24 / 1 |
| [offline](results/ethrex-light-offline-8round-1cpu-x86_64.jsonl) | 1 | 8 | 88.56 / 744.77 | 8.41× | 88.21 / 744.27 | 3.53 / 2.82 | 24 / 24 / 0 |
| [offline](results/ethrex-light-offline-8round-8cpu-x86_64.jsonl) | 8 | 8 | 55.95 / 744.29 | 13.30× | 93.46 / 751.80 | 3.21 / 2.80 | 24 / 24 / 1 |
| [static](results/ethrex-light-static-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.27 / 136.45 | 2.51× | 53.94 / 136.14 | 2.59 / 2.80 | 24 / 24 / 24 |
| [static](results/ethrex-light-static-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.68 / 136.08 | 6.00× | 57.64 / 138.24 | 2.33 / 2.81 | 24 / 24 / 24 |
| [static](results/ethrex-light-static-8round-1cpu-x86_64.jsonl) | 1 | 8 | 86.66 / 744.85 | 8.60× | 86.31 / 744.23 | 2.59 / 2.81 | 24 / 24 / 24 |
| [static](results/ethrex-light-static-8round-8cpu-x86_64.jsonl) | 8 | 8 | 54.05 / 752.26 | 13.92× | 91.03 / 760.26 | 2.33 / 2.81 | 24 / 24 / 24 |
| [static-repeat](results/ethrex-light-static-repeat-1round-1cpu-x86_64.jsonl) | 1 | 1 | 61.36 / 157.46 | 2.57× | 60.86 / 156.76 | 2.59 / 2.60 | 24 / 24 / 13 |
| [static-repeat](results/ethrex-light-static-repeat-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.93 / 123.05 | 5.37× | 55.61 / 125.20 | 2.33 / 2.61 | 24 / 24 / 24 |
| [static-repeat](results/ethrex-light-static-repeat-8round-1cpu-x86_64.jsonl) | 1 | 8 | 96.00 / 865.05 | 9.01× | 95.51 / 864.50 | 2.59 / 2.60 | 24 / 24 / 14 |
| [static-repeat](results/ethrex-light-static-repeat-8round-8cpu-x86_64.jsonl) | 8 | 8 | 52.58 / 686.95 | 13.06× | 80.75 / 691.39 | 2.33 / 2.59 | 24 / 24 / 24 |
| [current-advance](results/ethrex-light-current-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 61.59 / 135.81 | 2.21× | 61.22 / 135.47 | 12.27 / 2.81 | 24 / 24 / 0 |
| [current-advance](results/ethrex-light-current-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 30.35 / 136.90 | 4.51× | 70.14 / 138.92 | 11.69 / 2.72 | 24 / 24 / 0 |
| [static-advance](results/ethrex-light-static-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.56 / 137.38 | 2.52× | 54.20 / 137.06 | 2.59 / 2.71 | 24 / 24 / 24 |
| [static-advance](results/ethrex-light-static-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 21.43 / 136.15 | 6.35× | 57.49 / 138.41 | 2.33 / 2.81 | 24 / 24 / 24 |
| [jan1](results/ethrex-light-jan1-1round-1cpu-x86_64.jsonl) | 1 | 1 | 60.53 / 135.21 | 2.23× | 60.20 / 134.90 | 12.49 / 2.78 | 24 / 24 / 0 |
| [jan1](results/ethrex-light-jan1-1round-8cpu-x86_64.jsonl) | 8 | 1 | 27.69 / 135.76 | 4.90× | 64.04 / 137.92 | 11.87 / 2.68 | 24 / 24 / 0 |
| [jan1](results/ethrex-light-jan1-8round-1cpu-x86_64.jsonl) | 1 | 8 | 93.57 / 741.63 | 7.93× | 93.23 / 740.63 | 12.49 / 2.72 | 24 / 24 / 0 |
| [jan1](results/ethrex-light-jan1-8round-8cpu-x86_64.jsonl) | 8 | 8 | 62.55 / 748.78 | 11.97× | 97.44 / 754.53 | 11.87 / 2.72 | 24 / 24 / 0 |
| [jan1-advance](results/ethrex-light-jan1-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 60.79 / 135.33 | 2.23× | 60.37 / 134.95 | 12.41 / 2.72 | 24 / 24 / 0 |
| [jan1-advance](results/ethrex-light-jan1-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 28.70 / 138.47 | 4.82× | 65.08 / 140.63 | 11.81 / 2.68 | 24 / 24 / 0 |
| [compact](results/ethrex-light-compact-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.17 / 136.18 | 2.47× | 54.87 / 135.87 | 5.79 / 2.74 | 24 / 24 / 0 |
| [compact](results/ethrex-light-compact-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.86 / 137.52 | 6.02× | 61.38 / 139.82 | 5.46 / 2.74 | 24 / 24 / 0 |
| [compact](results/ethrex-light-compact-8round-1cpu-x86_64.jsonl) | 1 | 8 | 88.62 / 749.95 | 8.46× | 88.28 / 749.30 | 5.91 / 2.68 | 24 / 24 / 0 |
| [compact](results/ethrex-light-compact-8round-8cpu-x86_64.jsonl) | 8 | 8 | 57.40 / 752.20 | 13.10× | 93.83 / 759.76 | 5.55 / 2.78 | 24 / 24 / 0 |
| [compact-advance](results/ethrex-light-compact-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.15 / 136.09 | 2.47× | 54.80 / 135.63 | 5.76 / 2.68 | 24 / 24 / 0 |
| [compact-advance](results/ethrex-light-compact-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 23.98 / 137.19 | 5.72× | 60.00 / 139.30 | 5.52 / 2.70 | 24 / 24 / 0 |
| [packed](results/ethrex-light-packed-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.89 / 135.52 | 2.47× | 54.60 / 135.16 | 5.12 / 2.78 | 24 / 24 / 0 |
| [packed](results/ethrex-light-packed-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.87 / 136.02 | 5.95× | 58.08 / 138.06 | 4.93 / 2.77 | 24 / 24 / 0 |
| [packed](results/ethrex-light-packed-8round-1cpu-x86_64.jsonl) | 1 | 8 | 87.25 / 741.81 | 8.50× | 86.94 / 741.25 | 5.08 / 2.75 | 24 / 24 / 0 |
| [packed](results/ethrex-light-packed-8round-8cpu-x86_64.jsonl) | 8 | 8 | 55.68 / 741.60 | 13.32× | 90.78 / 748.99 | 4.90 / 2.78 | 24 / 24 / 0 |
| [packed-advance](results/ethrex-light-packed-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.01 / 136.09 | 2.47× | 54.70 / 135.76 | 5.13 / 2.70 | 24 / 24 / 0 |
| [packed-advance](results/ethrex-light-packed-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.33 / 135.39 | 6.06× | 57.59 / 137.46 | 4.88 / 2.78 | 24 / 24 / 0 |
| [stdcompact](results/ethrex-light-stdcompact-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.78 / 135.00 | 2.46× | 54.39 / 134.72 | 5.77 / 2.74 | 24 / 24 / 0 |
| [stdcompact](results/ethrex-light-stdcompact-1round-8cpu-x86_64.jsonl) | 8 | 1 | 23.84 / 138.21 | 5.80× | 58.38 / 140.48 | 5.56 / 2.68 | 24 / 24 / 0 |
| [stdcompact](results/ethrex-light-stdcompact-8round-1cpu-x86_64.jsonl) | 1 | 8 | 89.10 / 760.40 | 8.53× | 88.77 / 759.80 | 5.86 / 2.68 | 24 / 24 / 0 |
| [stdcompact](results/ethrex-light-stdcompact-8round-8cpu-x86_64.jsonl) | 8 | 8 | 57.67 / 748.17 | 12.97× | 91.37 / 755.34 | 5.47 / 2.72 | 24 / 24 / 0 |
| [stdcompact-advance](results/ethrex-light-stdcompact-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.81 / 135.35 | 2.47× | 54.51 / 135.08 | 5.82 / 2.79 | 24 / 24 / 0 |
| [stdcompact-advance](results/ethrex-light-stdcompact-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 24.61 / 137.46 | 5.59× | 58.60 / 139.49 | 5.45 / 2.68 | 24 / 24 / 0 |
| [sync](results/ethrex-light-sync-1round-1cpu-x86_64.jsonl) | 1 | 1 | 60.71 / 137.64 | 2.27× | 60.38 / 137.27 | 12.51 / 2.78 | 24 / 24 / 0 |
| [sync](results/ethrex-light-sync-1round-8cpu-x86_64.jsonl) | 8 | 1 | 28.53 / 135.43 | 4.75× | 62.98 / 137.51 | 11.95 / 2.68 | 24 / 24 / 0 |
| [sync](results/ethrex-light-sync-8round-1cpu-x86_64.jsonl) | 1 | 8 | 93.19 / 745.92 | 8.00× | 92.85 / 745.37 | 12.47 / 2.78 | 24 / 24 / 0 |
| [sync](results/ethrex-light-sync-8round-8cpu-x86_64.jsonl) | 8 | 8 | 63.74 / 748.63 | 11.75× | 97.85 / 756.15 | 11.93 / 2.72 | 24 / 24 / 0 |
| [sync-advance](results/ethrex-light-sync-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 61.37 / 136.47 | 2.22× | 61.06 / 136.18 | 12.38 / 2.68 | 24 / 24 / 0 |
| [sync-advance](results/ethrex-light-sync-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 29.40 / 135.47 | 4.61× | 62.96 / 137.68 | 11.96 / 2.75 | 24 / 24 / 0 |
| [synccompact](results/ethrex-light-synccompact-1round-1cpu-x86_64.jsonl) | 1 | 1 | 54.82 / 137.64 | 2.51× | 54.50 / 137.36 | 5.84 / 2.75 | 24 / 24 / 0 |
| [synccompact](results/ethrex-light-synccompact-1round-8cpu-x86_64.jsonl) | 8 | 1 | 23.65 / 135.56 | 5.73× | 57.55 / 137.54 | 5.54 / 2.71 | 24 / 24 / 0 |
| [synccompact](results/ethrex-light-synccompact-8round-1cpu-x86_64.jsonl) | 1 | 8 | 87.90 / 744.80 | 8.47× | 87.57 / 744.25 | 5.91 / 2.72 | 24 / 24 / 0 |
| [synccompact](results/ethrex-light-synccompact-8round-8cpu-x86_64.jsonl) | 8 | 8 | 56.09 / 749.49 | 13.36× | 90.76 / 757.10 | 5.53 / 2.78 | 24 / 24 / 0 |
| [synccompact-advance](results/ethrex-light-synccompact-advance-1round-1cpu-x86_64.jsonl) | 1 | 1 | 55.39 / 135.74 | 2.45× | 55.06 / 135.19 | 5.83 / 2.78 | 24 / 24 / 0 |
| [synccompact-advance](results/ethrex-light-synccompact-advance-1round-8cpu-x86_64.jsonl) | 8 | 1 | 22.52 / 135.13 | 6.00× | 58.06 / 137.28 | 5.46 / 2.78 | 24 / 24 / 0 |

The `sync` and `synccompact` runs repeated the network-capable comparison.
The later `stdcompact` and `packed` runs used the same C++ object files.
Packing relocations and discarding unused sections reduced the executable
from 9,529,016 to 8,341,760 bytes. The [direct comparison](PERFORMANCE-COVERAGE.md#light-client-verification)
isolates the impact on peak memory. Both still lost to Ethrex on RSS.

The `lazy` build (`b84ff681d270`) also defers OpenSSL loading. The
paired control (`c72dbd3c26e6`) rebuilt `packed` from the same sources
after the dial deadline change. The new build reduced peak RSS on file
inputs in all 48 direct pairs. Ethrex retained its memory advantage.

The [size-optimized build](../tools/ethrex-light/README.md) (`7246dbec17d4`)
uses the same code with `-Os` and separate sections. It reduced median
peak RSS further, to 3.65–4.12 MB, at the cost of higher median elapsed
time in each of the six workloads compared with the separate `lazy`
runs. Ethrex used less memory in all 144 pairs with this variant.

The next two builds used the same size flags. The `stdio` variant
(`92d046ada327`) reads bounded JSON files directly into the parser's
input buffer and uses C output functions. The `affinity` variant
(`7b873ac2cf4f`) also limits verification workers to the CPUs allowed
by Linux. The [eight-CPU advance](results/ethrex-light-affinity-advance-1round-8cpu-x86_64.jsonl)
took 19.36 ms versus 135.96 ms in Ethrex. Peak RSS was still higher
at 3.87 versus 2.68 MB. [Direct measurements](PERFORMANCE-COVERAGE.md#light-client-verification)
separate the effects of file handling and worker count.

The `bootstrap` build drops temporary committee data before parsing the
updates. The [eight-CPU finality advance](results/ethrex-light-bootstrap-advance-1round-8cpu-x86_64.jsonl)
took 19.34 ms versus 137.30 ms. Ethrex still used 0.89 MB less peak memory.

The `compactkeys` build [packs committee keys](PERFORMANCE-COVERAGE.md#decoding-sync-committee-keys)
as it parses the JSON. Its eight-CPU finality advance took 19.02 ms
versus 137.74 ms for Ethrex. Ethrex used less peak memory in all
144 pairs against this build.

The `borrow` build uses a reference to the update during verification.
Its [eight-CPU advance](results/ethrex-light-borrow-advance-1round-8cpu-x86_64.jsonl)
took 19.07 ms versus 137.03 ms for Ethrex. C++ still used 0.84 MB more
peak memory. In [direct pairs](PERFORMANCE-COVERAGE.md#light-client-verification)
the previous C++ build was slightly faster.

The [compact build](LIGHT-JSON.md) (`fd5e8d1998b2`) retains HTTP and
libp2p. It loads libcurl on demand and links libcrypto and the C++
runtime statically. On eight CPUs, median peak RSS during the finality
advance fell from 11.81 MB to 5.52 MB across separate runs. The executable
grew from 2,836,160 to 9,504,896 bytes. Ethrex still used less peak memory
in every compact pair. These file inputs never trigger an HTTP request.

The `jan1` rows use the January 1 network-capable build (`d72ea6c9e740`).
It lost on peak memory in all 144 pairs. The earlier builds labeled
`initial` and `current` (`a54d79fd09e2` and `263c370dcbfe`)
include the transport code, before and after adding retries for HTTP
reads by root. Neither initiates network requests in this test.
The offline binary (`21eda5ed6139`) omits transport dependencies and
links the C++ runtime statically. The static binary (`d0974e84fe3e`)
also links libc statically. The repeat rows use the same binaries on a
second GCP guest. All rows use the same Rust release adapter
(`b34fc233d49f`) running the pinned Ethrex verification modules from
[`bf296277`](https://github.com/lambdaclass/ethrex/tree/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/src/light_client).
All nine upstream tests in those modules passed.

The benchmark excludes public HTTP, P2P, full state transitions, storage
and validator duties. Process RSS includes runtime and linking differences.
The [reproduction guide](../tools/ethrex-light/README.md) covers builds
and runs. To reconstruct the table and recheck the pinned fixtures, run

```sh
python3 -B tests/verify_ethrex_light.py --refs ../eth-cl-refs --table
```

## Reusing the light store

On December 30, 2026, two three-round sessions on GCP used
[PublicNode](https://ethereum-beacon-api.publicnode.com) and a trusted mainnet
checkpoint at slot 15,983,936. SSZ tracked optimistic slots 15,984,067–069
and JSON tracked 15,984,071–073. All six rounds verified the same finalized
block at 15,984,000. Its root matched the separate C++ follower's signed
block replay with 64 verified columns and a finality proof signed by 508
committee members. A separate check recomputed all seven block roots from
canonical headers fetched by slot. The [run record](results/mainnet-light-poll-15984000.json)
identifies the binary, inputs and returned heads. Both clients used the same
HTTP provider. This does not establish independent peer sync or execution validity.

Eight automatic rounds on the pinned Ethrex Sepolia Gloas capture returned
the same verified heads in both HTTP formats. Keeping the store and connection
open reduced requests from 32 to 18 and connections from eight to one.
The server counted the response bodies excluding headers. See the
[wire counts and output hashes](results/ethrex-poll-x86_64.jsonl).

| Transport | Eight fresh processes | One session | Fewer bytes |
| --- | ---: | ---: | ---: |
| Compact JSON | 921,048 B | 150,971 B | 83.6% |
| SSZ | 432,160 B | 68,804 B | 84.1% |

The loopback server repeated the same signed head. The client verified
each finality and optimistic update, including repeats. A live provider may
close connections, return new heads or require more committee pages.
The test uses 30 ms slots to exercise scheduling. No latency or sync-speed
claim follows from these byte counts.

### Decoding the Ethrex capture

The C++ JSON reader fills each fixed-size byte field directly and allocates
each vector once. The [benchmark](../tests/light_json_bench.cpp) compares
this reader with the one at `36cdf29`. Both benchmark executables linked
the same objects apart from `light_json.o`. The [pinned Ethrex
files](https://github.com/lambdaclass/ethrex/tree/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/testdata/sepolia)
supply the inputs. The table compares two C++ builds.

| GCP Linux x86-64 | Previous median | New median | Faster pairs |
| --- | ---: | ---: | ---: |
| [First guest](results/ethrex-json-decode-x86_64.jsonl) | 6.017 ms | 4.741 ms | 7/8 |
| [Second guest](results/ethrex-json-decode-repeat-x86_64.jsonl) | 2.876 ms | 2.300 ms | 7/8 |

Each sample averages 250 in-memory decodes after one warm-up. A decode
covers 171,267 JSON bytes across the bootstrap, a range of two full updates,
finality and optimistic responses. Both processes ran on one logical CPU in
alternating order. Wall time varied on the shared guests. The second guest
showed a 20.0% reduction. Validation after every decode checked the five SSZ
bodies against the SHA-256 digest of the independent Python encoding. Timing
excludes those checks, disk reads, HTTP, signature verification and destruction
of the returned objects.

```sh
make -j6 build/light build/light-json-bench
build/light-json-bench ../eth-cl-refs 250
python3 -B tests/ethrex_http.py build/light ../eth-cl-refs --bench-polls 8
python3 -B tests/compare_light.py ../eth-cl-refs
```

## Light client HTTP timing

The [transport test](../tests/ethrex_http.py) serves the pinned [Ethrex Sepolia Gloas capture](LIGHT-JSON.md#http-interoperability-checks) on a loopback HTTP server. Each run starts a C++ process and uses one connection for four GETs covering the bootstrap, committee update, finality update and optimistic update. The timer includes downloading and verifying them and printing both heads. Each pair alternates the first encoding. One warm-up pair is excluded. All 80 timed runs returned byte-identical head reports.

| Machine | JSON median | SSZ median | Pairs where SSZ finished faster |
| --- | ---: | ---: | ---: |
| [M3 Pro ARM64](results/light-transport-arm64.json) | 18.677 ms | 17.463 ms | 17 of 20 |
| [Xeon VM x86-64](results/light-transport-x86_64.json) | 30.858 ms | 28.439 ms | 19 of 20 |

Across all four response bodies, compact JSON used 115,131 bytes and SSZ used 54,020 bytes. The server prepared both sets before timing. The experiment excludes TLS, external network latency and checkpoint downloads. It compares two transports in the same C++ client.

```sh
make -j4 build/light
python3 -B tests/ethrex_http.py build/light ../eth-cl-refs --bench-pairs 20
```

## SSZ-snappy framing on the Orb capture

These measurements time one encode, decode and byte comparison for each of 177 signed blocks and 176 execution payload envelopes from the [Orb prefix](ORBIT.md). Inputs are resident in memory. Each run covers 117,712,768 input bytes and 117,733,424 framed bytes. All 28 runs had the same SHA-256 fingerprint of ordered wire-message digests.

| Host | Before | After | Throughput ratio |
| --- | ---: | ---: | ---: |
| [M3 Pro ARM64](results/wire-arm64.jsonl) | 580.02 ms | 30.64 ms | 18.93× |
| [Xeon x86-64 VM](results/wire-x86_64.jsonl) | 852.67 ms | 69.15 ms | 12.33× |

Times are medians of seven alternating pairs per host. The new build uses CRC32C instructions when available, reserves framing space once and appends the framed payload directly. It retains the table-based checksum for portable builds. The benchmark uses the same uncompressed Snappy chunk format throughout. It excludes disk reads, SSZ interpretation, consensus checks, transport and the fingerprint calculation.

Run `make build/wire-bench && build/wire-bench ../eth-cl-refs/orb-devnet-1` on each build. The baseline used the unchanged framing code from `a411e93` with the same benchmark driver. The program prints counts, fingerprint and elapsed time. Numbers may vary with simultaneous builds and test traffic.

## Retaining decoded SSZ in range sync

On December 30, the [request and response benchmark](../tests/reqresp_bench.cpp) compared two ways to recover the signed SSZ from each decoded message. Both paths parse the same response and check its association with the request, including block roots and ancestry. One serializes the result again. The other retains the decoder's uncompressed bytes for [range sync](RANGE-SYNC.md). Both reproduced every input byte.

| Host | Re-encode median | Retain median | Pairs faster with retention | Envelopes alone, re-encode → retain |
| --- | ---: | ---: | ---: | ---: |
| [M3 Pro, Apple Clang 21](results/reqresp-retain-arm64.jsonl) | 287.96 ms | 281.38 ms | 14 of 20 | 5.98 → 4.17 ms |
| [Xeon VM, GCC 13.3](results/reqresp-retain-x86_64.jsonl) | 1,816.64 ms | 1,789.71 ms | 15 of 20 | 10.38 → 8.04 ms |

Each pass reads 177 blocks and 176 envelopes in 24 batches spanning Orb slots 1 through 192. The 117,735,189 response bytes include the success codes and fork digests. The benchmark excludes one warm-up pair and alternates the first path in each timed pair. It compares bytes outside the timer. Block processing dominates the total. The small differences on these shared machines apply only to in-memory decoding and SSZ recovery. The measurements exclude disk, network, signature verification, state transition and execution.

```sh
make -j4 build/reqresp-bench
build/reqresp-bench ../eth-cl-refs/orb-devnet-1 20
```

## Batching SSZ hashes for Izar signatures

The [SSZ implementation](../src/hash.cpp) processes all pairs at one level of the 71-chunk tree for a 2,264-byte signature together. It uses the same hashtree library as validator pages. It pads the final chunk with zero bytes and uses the zero subtree for each missing sibling. The wire encoding and signature verification are unchanged.

The [paired decoder comparison](../tools/compare-reqresp.py) uses the retained path above in both builds. Each row compares revision `061293e` with the batched implementation on the same Orb responses. It excludes a warm-up pair and alternates the first binary. Each process also performs one untimed warm-up. The timer covers in-memory decode, response checks and SSZ recovery.

| Host | Earlier median | Batched median | Throughput ratio | Pairs faster |
| --- | ---: | ---: | ---: | ---: |
| [M3 Pro, Apple Clang 21](results/izar-ssz-arm64.jsonl) | 223.95 ms | 160.92 ms | 1.39× | 8 of 8 |
| [Xeon VM, GCC 13.3](results/izar-ssz-x86_64.jsonl) | 1,745.16 ms | 670.00 ms | 2.60× | 8 of 8 |

Use a separate release build at `061293e` for `BEFORE`. Each run checks the input fingerprint and all recovered bytes. Block roots account for the improvement. Across both hosts the median envelope time changed by less than 0.1 ms.

```sh
make -j4 build/reqresp-bench
tools/compare-reqresp.py "$BEFORE/build/reqresp-bench" build/reqresp-bench \
  ../eth-cl-refs/orb-devnet-1 --pairs 8
```

## Checking column proofs

For Orb slot 7,814, each run verified the same 512 cells from eight blobs and columns 0 through 63. Four workers each verified 16 columns. The first method invoked c-kzg once per column and the second invoked it once per worker. Both used the same executable and trusted setup. Timings are medians of seven alternating pairs after one warmup pair.

| Host | One column per call | 16 columns per call | Throughput ratio |
| --- | ---: | ---: | ---: |
| [M3 Pro ARM64](results/column-bench-arm64.jsonl) | 54.828 ms | 13.036 ms | 4.21× |
| [Xeon x86-64 VM](results/column-bench-x86_64.jsonl) | 115.490 ms | 27.594 ms | 4.19× |

The timer covers worker dispatch, dimension checks, scratch allocations, packing and proof verification. It excludes downloads, setup loading, SSZ decoding, signed transitions and Engine calls. The production follower, builder and recovery code use groups of columns, with a scratch buffer for at most 512 cells or a single larger column. Recovery checks duplicate inputs individually by distinct index.

The reference implementations illustrate two useful tradeoffs. [Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/crypto/kzg/src/lib.rs#L232-L301) groups by column index and can identify the failing column. [Rattle](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/sidecars/src/checks.rs#L108-L146) can combine multiple columns in one call. For a single-source response the C++ follower rejects the entire set on any invalid proof. The table compares two grouping strategies in C++ and does not measure either reference client.

To reproduce the measurements, use the [public Orb sidecar capture](COLUMN-SYNC.md#public-orb-check).

```sh
make -j4 build/column-subset-test
build/column-subset-test .deps/c-kzg/src/trusted_setup.txt \
  build/orb-devnet-1/cl/config.yaml build/columns-7814 --bench
```

### Live Orb column checks

On December 30 Singapore time, two independent runs of [the column-aware follower](COLUMN-SYNC.md#check-columns-during-follow) advanced from slot 8,320 to 8,352 and then to 8,384. They used the public Orb Beacon API, block-root ancestry, three concurrent envelope downloads and four verification threads. The first run checked one column per c-kzg call. The second used the grouped method. Each saved [state](results/orb-columns-8384.jsonl) matched both the public SSZ and the concurrently running C++ consensus and execution pair byte for byte. The column checks ran separately from the Engine pair.

The restart required another check of slot 8,352 and its 14 blobs. Counting that root once gives **62 distinct blob-bearing bids, 446 blob commitments, 3,968 sidecars and 28,544 verified cells**. Each request covered indices 0 through 63. A separate redownload of all 128 sidecars at slots 7,813 and 7,814 returned both sets in a different order. Every sidecar matched the saved bytes at its own index.

## Fetching signed Orb columns

The [paired benchmark](../tests/column_prefetch_bench.py) replays the [pinned Orb branch from 8384 to 8415](ORBIT.md#checking-orb-columns-from-slot-8384-through-8415) over loopback. Both modes use four verification threads and up to four concurrent envelope requests. Only the column window changes. The server holds the 87 signed objects and sidecar lists in memory. It optionally delays each of the 28 sidecar reads by 40 ms. The other 60 responses have no artificial delay.

| Host and added delay per sidecar list | Serial median | Four in flight | Serial time / parallel time |
| --- | ---: | ---: | ---: |
| [M3 Pro, 0 ms](results/column-prefetch-arm64-0.jsonl) | 1.921 s | 1.906 s | 1.01× |
| [M3 Pro, 40 ms](results/column-prefetch-arm64-40.jsonl) | 3.373 s | 2.044 s | 1.65× |
| [Xeon VM, 0 ms](results/column-prefetch-x86_64-0.jsonl) | 5.034 s | 4.916 s | 1.02× |
| [Xeon VM, 40 ms](results/column-prefetch-x86_64-40.jsonl) | 6.130 s | 5.003 s | 1.23× |

Each row excludes one warm-up pair and includes five alternating pairs of new processes. Times include startup, fetching, signed transitions, KZG checks and writing the checkpoint. Both hosts reached four simultaneous delayed reads. Without added delay the difference was small. These measurements exclude execution and describe the fixture server and two machines only. The [eth-cpp test](ORBIT.md#checking-orb-columns-from-slot-8384-through-8415) separately exercises missing columns, retry and restart.

Every run matched the 88 expected HTTP requests, 28 verified column lists in chain order, 30 payload slots and the exact output digest. To repeat after capturing the fixture, run

```sh
for delay in 0 40
do
  python3 -B tests/column_prefetch_bench.py --beacon build/beacon \
    --config "$config" --state "$state" --fixture "$fixture" --runs 5 --delay-ms "$delay"
done
```

A separate read from the public Orb Beacon API used both windows at four from slot 8640 to 8672. The follower checked 32 blocks, 33 envelopes and 14,464 cell proofs over 226 commitments. Its 31 archived lists contained 1,984 sorted sidecars. The [saved state](results/orb-columns-8672.jsonl) matched both the public state and the independent C++ pair byte for byte. The pair reported canonical execution height 8221. Only the pair had an Engine attached.

## Fetching signed Orb ancestry

The [ancestry mode](ORB-SIBLINGS.md#parallel-ancestry-requests) speculatively requests earlier slots. Each candidate has to match the parent root of the selected child. On the same [8384 to 8415 capture](ORBIT.md#checking-orb-columns-from-slot-8384-through-8415), the two missed slots required two 404 responses and two by-root retries. The wider window therefore issued 33 block requests, up from 29.

| M3 Pro, delay per block request | Serial median | Window of four | Pairs where four finished faster | Peak simultaneous block reads with four |
| --- | ---: | ---: | ---: | ---: |
| [0 ms](results/ancestry-arm64-0.jsonl) | 2.450 s | 2.290 s | 2 of 5 | 1 |
| [40 ms](results/ancestry-arm64-40.jsonl) | 5.341 s | 4.217 s | 3 of 5 | 4 |

Repeat the column benchmark above with `--ancestry`. The server applies the delay only to block requests. Both modes use envelope and column windows of four. Each row excludes one warm-up pair. All runs verified 29 signed blocks, 30 envelopes and 1,792 sidecars covering 217 blobs, then wrote the same state bytes. The higher number of requests and the spread across runs matter when choosing a window. These loopback runs exclude execution.

## Fetching signed Orb envelopes

On the M3 Pro, [five alternating pairs](results/envelope-prefetch-arm64.jsonl) following the [signed fork at slot 8115](ORB-SIBLINGS.md) took a median **2.099 s** with serial downloads and **0.649 s** with four envelope requests in flight. The 3.23× ratio describes this loopback setup. Its server adds 50 ms per envelope request and no delay to block or header requests. All ten processes requested the same 31 signed blocks and 32 signed envelopes and wrote the exact public 8128 checkpoint. Each used three verification threads. There was no external Engine in this measurement.

The timer includes starting a process, fetching the header and ascending from the head by parent root to the trusted checkpoint, verifying the selected branch in forward order and writing the post-state. It excludes initial fixture loading, the final digest comparison and server shutdown. The parallel option decodes signed block messages during the backward traversal to identify required parent bids. It still applies their full signed transitions. The default remains serial because the extra decoding can cost more than the overlap saves on low-latency sources.

Run `python3 -B tests/envelope_bench.py build/beacon --cache build/peer-siblings --delay-ms 50 --pairs 5` on the saved branch to reproduce the experiment.

## Signed Orb fork-choice replay

The [paired benchmark](../tests/branch_bench.py) compares `beacon-forks` at `e25b2da` and `21a4fc6`. The latter shares unchanged validator registries between snapshots and reuses the most recent committee calculations. Each row shows medians from six alternating pairs after a separate warm-up pair. Both executables use four threads. Peak resident memory is the operating system’s high-water mark for the child process.

| Host | Input | Wall time in ms, before → after | Speedup | Faster pairs | Peak MiB, before → after |
| --- | --- | ---: | ---: | ---: | ---: |
| [M3 Pro](results/branch-singles-arm64.jsonl) | 451 singles | 476.8 → 85.9 | 5.55× | 6/6 | 53.6 → 47.1 |
| [Xeon VM](results/branch-singles-x86_64.jsonl) | 451 singles | 2,848.9 → 438.3 | 6.50× | 6/6 | 51.8 → 39.6 |
| [M3 Pro](results/branch-blocks-arm64.jsonl) | 192 slots | 2,362.2 → 1,806.7 | 1.31× | 6/6 | 1214.3 → 484.1 |
| [Xeon VM](results/branch-blocks-x86_64.jsonl) | 192 slots | 17,644.2 → 13,521.1 | 1.30× | 6/6 | 1193.6 → 461.0 |

The first workload checks and queues 451 signed individual votes reconstructed from the public Orb capture, with two blocks, two envelopes and three observations. The second processes 177 signed blocks and 176 envelopes over 192 slots with pruning. Both builds produced byte-identical observations on each host. The trace hashes also matched across hosts.

Timing includes startup, input reads, signature checks, transitions and reporting. Preparing event files and checking the output happen outside the timer. These runs assume execution validity and availability. They compare two builds of this C++ client on shared hosts. They do not measure peer sync, live duty latency, other clients or the cost of running a paired execution client.

Supply the two release binaries and a [saved Orb capture](ORBIT.md).

```sh
for kind in singles blocks
do
  python3 -B tests/branch_bench.py "$BEFORE" "$AFTER" "$CACHE" --case "$kind" --pairs 6
done
```

### RANDAO history across branches

In a later M3 Pro run the baseline already shared unchanged Izar attesting sets. The candidate also shares the 65,536-entry RANDAO history and records one changed mix per snapshot. A write to another index or a request for mutable access can require a private copy. A caller that requests the entire contiguous array can also cause materialization.

| Input and paired samples | Median peak bytes before | Median peak bytes after | Pairs using less memory | Wall time before → after |
| --- | ---: | ---: | ---: | ---: |
| [192 slots](results/randao-blocks-arm64.jsonl) | 486,023,168 | 245,841,920 | 6 of 6 | 3.996 s → 3.773 s |
| [451 singles](results/randao-singles-arm64.jsonl) | 50,053,120 | 45,481,984 | 4 of 4 | 108.72 ms → 99.04 ms |

Both observation traces matched their pinned hashes. The 192-slot run cut median peak memory by 49.4%. Wall time improved in three of six block pairs and four of four vote pairs on a busy machine. The experiment used the command above with six block pairs and four vote pairs. Execution validity and availability were assumed. The tests also compared intermediate state values, encoded SSZ and roots at Orb slots 31, 96 and 192.

### Block and state history across branches

The next M3 Pro comparison starts at `964259b`. The candidate shares unchanged inactivity scores and slashings across snapshots, plus the two 8,192-entry root histories. A snapshot keeps a private replacement for up to one page of 64 roots in each history. A write beyond the page or an accessor demanding a contiguous vector may still require a full copy.

| Input | Median peak bytes before | Median peak bytes after | Pairs using less memory | Median wall time before → after |
| --- | ---: | ---: | ---: | ---: |
| [192 slots](results/history-blocks-arm64.jsonl) | 243,720,192 | 130,596,864 | 6 of 6 | 1.199 s → 1.187 s |
| [451 singles](results/history-singles-arm64.jsonl) | 44,843,008 | 43,155,456 | 4 of 4 | 64.04 ms → 63.88 ms |

The same paired command above alternated execution order and excluded the warm-up pair. Both signed observation traces matched. The 192-slot run reduced median peak memory by 46.4%. Wall time changed by less than 1% in both cases. These figures cover local fork-choice replay with execution validity and availability assumed. They do not measure live synchronization or establish a throughput lead over other clients.

The follow-up build `5d71e02` uses a 64-root page for RANDAO changes as well. It also guards the validator cache against retained writes. Against the same `964259b` baseline, [six new pairs](results/history-wide-blocks-arm64.jsonl) reduced median peak memory from 243,810,304 to 122,798,080 bytes. Elapsed time moved from 1.257 to 1.245 seconds. For [451 singles](results/history-wide-singles-arm64.jsonl) peak memory moved from 44,802,048 to 43,122,688 bytes in six pairs.

### Signed Orb blocks 12065 through 13056

On December 30, 2026, both Linux x86-64 clients replayed [976 signed Orb blocks](ORBIT.md#paired-replay-with-data-availability-after-slot-12064) from the same state at slot 12,064, with the same signed envelopes. Four pairs alternated launch order on a shared GCP VM, using six threads per process. All eight output files matched the separately downloaded public state at 13,056. The [individual samples and binary hashes](results/orb-12065-13056-x86_64.jsonl) include full process startup, validation and output. Hash comparisons ran outside the timing window.

| Median per process | C++ | eth-cl-rattle v0.5.1 |
| --- | ---: | ---: |
| Elapsed seconds | 8.467 | 39.171 |
| CPU seconds | 20.025 | 39.430 |
| Peak RSS in bytes | 44,003,328 | 55,640,064 |

C++ took less time and less peak memory in all four pairs, for **4.63×** the median replay throughput on these inputs. This measures the signed Izar transition with cached files. It excludes fetching, verifying data columns, running the Engine and live validator duties. On [two signed mainnet epochs](#two-signed-mainnet-epochs) C++ took 8.4% longer than Rattle.

Both clients returned exit status 1 on a separate control that replaced the first block's proposer signature with the second block's signature. C++ wrote no state. With `--out`, Rattle wrote a file despite reporting a signature error. The harness discarded that output and repeated the negative check without `--out` before timing the valid sequence.

```sh
python3 -B tools/compare.py --metrics --threads 6 --runs 4 \
  --expected "$states/state-13056.ssz" --payload-dir "$range/envelopes" \
  build/beacon "$RATTLE" "$config" "$states/state-12064.ssz" "$range"/blocks/*.ssz
```

### Signed Orb blocks 10977 through 12064

On the M3 Pro, four alternating pairs of `5d71e02` and eth-cl-rattle `32df904` processed [the same 1,070 signed blocks](ORBIT.md#orb-replay-through-slot-12064), with six threads per process. All eight outputs matched the public state's SHA-256. The [raw timing samples](results/orb-10977-12064-arm64.jsonl) show a median of 3.746 seconds in C++ versus 8.680 seconds in Rattle, or 2.32× the throughput. Median peak memory was 49,782,784 versus 59,924,480 bytes. C++ had lower wall time and peak memory in all four pairs. The difference applies to this local replay. It excludes the Engine, HTTP, data availability and live validator work.

```sh
python3 -B tools/compare.py --metrics --threads 6 --runs 4 \
  --expected "$states/state-12064.ssz" --payload-dir "$range/envelopes" \
  build/beacon "$RATTLE" "$config" "$states/state-10976.ssz" "$range"/blocks/*.ssz
```

## Replay timing

For signed block replay, each pair starts two new processes in alternating order. Both clients use the same thread count, config, starting state and ordered signed blocks. The timer includes input, initial cache construction, signature and state-root checks, serialization and writing a post-state. It excludes hashing that output for comparison. The harness rejects any post-state digest mismatch. Relative throughput is reference time divided by C++ time for the same number of blocks.

### Eight-CPU signed replay against Rattle

On December 30, four pairs per range ran on a shared GCP Linux x86-64 guest,
pinned to logical CPUs 0–7. Both programs used eight threads. The same
C++ executable (`415e63ee0a34`) and Rattle v0.5.1 release (`e249c9a80c13`)
ran each workload. Each rejected a substituted proposer signature before timing.
All 24 final SSZ files matched the saved checkpoints. The links contain the
individual measurements and SHA-256 values.

| Signed blocks | C++ median | Rattle median | Faster C++ pairs | CPU seconds, C++ / Rattle | Peak MB, C++ / Rattle |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Mainnet Fulu, 15,982,593–15,982,656](results/mainnet-15982656-8cpu-x86_64.jsonl) | 14.215 s | 13.951 s | 2/4 | 69.05 / 43.22 | 876.82 / 1,149.56 |
| [Public Orb Izar, 13,441–13,472](results/orb-13441-13472-8cpu-x86_64.jsonl) | 0.954 s | 2.019 s | 4/4 | 2.03 / 2.41 | 43.45 / 51.88 |
| [Minimal Fulu to Gloas, 1–39](results/fulu-gloas-39-8cpu-x86_64.jsonl) | 0.452 s | 0.545 s | 4/4 | 0.73 / 0.54 | 21.30 / 21.30 |

On the two mainnet epochs, C++ took 1.9% more wall time and 59.8% more CPU
time with 23.7% less peak RSS. The elapsed ranges overlapped (13.98–14.50 s
for C++, 12.95–14.52 s for Rattle). On Orb, C++ reached 2.12× Rattle's
median throughput. On the minimal chain, C++ reached 1.21× but used more
CPU time in every pair. Identical RSS readings on that small input can
reflect the launcher's memory footprint. CPU times sum all threads.

The [64 signed block digests](results/mainnet-15982656.sha256) matched on
both GCP guests. Before repeating the two-epoch comparison, run
`(cd blocks && sha256sum -c ../mainnet-15982656.sha256)` with the manifest
beside the block directory. Each log identifies the mainnet config, starting
SSZ and expected final SSZ by SHA-256. The Rattle, Prysm and C++ comparisons
used the same inputs but ran as separate alternating pairs.

The Orb range includes [validator 45221's finalized vote](results/orb-included-13441.json).
Both Orb and the minimal chain used cached signed envelopes. These runs
exclude peer sync, data availability, execution and validator duties.

### Prysm on two signed mainnet epochs

The [Prysm comparison](results/mainnet-15982656-prysm-8cpu-x86_64.jsonl)
used the same C++ binary, mainnet checkpoint, signed blocks through
15,982,656 and expected SigP state as the eight-CPU Rattle run. This was a
separate four-pair run on the same shared GCP guest. Both commands rejected
the swapped proposer signature. All eight saved states matched the SigP
download byte for byte. C++ finished first in all four pairs, with **5.13×**
the median replay throughput of this Prysm invocation.

| Median | C++ | Prysm adapter |
| --- | ---: | ---: |
| Elapsed time | 14.591 s | 74.885 s |
| CPU time | 71.31 s | 98.34 s |
| Peak RSS | 876.76 MB | 3,845.75 MB |

The [repeat with committee selection](results/mainnet-committee-prysm-8cpu-x86_64.jsonl)
kept the Prysm executable, inputs, CPU set and signature control unchanged.
Both commands rejected the control and all eight outputs matched the public
state. C++ finished first in four of four pairs with median times of
15.262 versus 74.256 seconds, or 4.87× the adapter's throughput. CPU time
was 77.58 versus 98.46 seconds and peak RSS was 876.76 versus 3,847.64 MB.
This repeat does not isolate the effect of committee selection. The direct
[C++ comparison](#selecting-committee-members) measures that change.

The [small Go adapter](../tools/prysm-replay/main.go) calls the upstream
[`VerifyBlockSignatureUsingCurrentFork`](https://github.com/OffchainLabs/prysm/tree/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/core/blocks)
and [`ExecuteStateTransition`](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/core/transition/transition.go)
for each block. The separate proposer check matters because the
[transition signature batch](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/core/transition/transition_no_verify_sig.go)
covers RANDAO, attestations and BLS changes. The adapter checks the mainnet
genesis root and Fulu schedule, writes the full post-state and calls
`Sync`. The [pcli debug command](#signed-mainnet-block-15976033)
is excluded from the single-block timings. These measurements cover the
adapter's direct calls to Prysm at `24cc458` with Go 1.26.10 and
`GOMAXPROCS=8`. A running node can use different caches and batching.

To reproduce, use a clean checkout at the pinned revision in `$PRYSM`.
Use the same uncompressed ordered SSZ range and signed replay inputs.

```sh
root=$PWD
(cd "$PRYSM" && GOWORK=off go build -mod=readonly -trimpath \
  -o "$root/build/prysm-replay" "$root/tools/prysm-replay/main.go")
taskset -c 0-7 python3 -B tools/compare.py --threads 8 --runs 4 --metrics \
  --reference-label prysm --expected expected.ssz --signature-control \
  build/beacon build/prysm-replay config.yaml start.ssz blocks/*.ssz
```

### Teku on two signed mainnet epochs

The [Teku run](results/mainnet-15982656-teku-8cpu-x86_64.jsonl) paired
the same C++ build (`415e63ee0a34`) with Teku 26.12.1 on a second shared
GCP guest. Both commands rejected the substituted signature and produced
the expected SigP state in every timed run. All four pairs favored C++,
with **6.79×** Teku's median replay throughput on this workload.

| 64 signed blocks | Median | Observed range |
| --- | ---: | ---: |
| C++ beacon | 17.003 s | 13.366–22.346 s |
| Teku 26.12.1 | 115.447 s | 97.335–149.844 s |

The comparison used CPUs 0–7, one process per client per range, and a
single container launch for all 64 blocks in each Teku sample. The timer
includes Docker and JVM startup. Both clients read the same staged files.
The harness disables networking in the container and pins the local image
by digest. It reports only elapsed time because the Docker CLI's child
resource counts do not cover the full container. Host load varied
substantially. Compare within this run only.

```sh
taskset -c 0-7 python3 -B tools/compare.py --threads 8 --runs 4 \
  --reference-label teku --expected expected.ssz --signature-control \
  build/beacon consensys/teku:26.12.1 config.yaml start.ssz blocks/*.ssz
```

### Streaming mainnet checkpoints

The checkpoint writer fills the SSZ offsets before writing the fixed
section, then emits the registry in batches of up to 4,096 records. It
retains temporary-file replacement and `fsync`. Unit tests compare the
saved bytes to the standard SSZ encoder for all ten forks, including
8,192 and 8,193 validators. The benchmarks compare the new executable
(`d2f231521380`) with the previous C++ build (`415e63ee0a34`).

| Eight-CPU median | Streaming | Previous | Faster streaming pairs |
| --- | ---: | ---: | ---: |
| [Save 341,337,317 bytes at 15,976,032](results/mainnet-15976032-stream-8cpu-x86_64.jsonl) | 1.952 s | 2.727 s | 6/6 |
| [Replay 33 signed blocks through 15,976,065](results/mainnet-15976065-stream-8cpu-x86_64.jsonl) | 15.219 s | 16.865 s | 4/4 |
| [Replay 64 signed blocks through 15,982,656](results/mainnet-15982656-stream-8cpu-x86_64.jsonl) | 20.161 s | 17.795 s | 0/4 |
| [Save 341,251,117 bytes at 15,982,656](results/mainnet-15982656-save-8cpu-x86_64.jsonl) | 0.667 s | 1.049 s | 6/6 |
| [Repeat the same 64 signed blocks](results/mainnet-15982656-stream-repeat-8cpu-x86_64.jsonl) | 13.095 s | 14.034 s | 4/4 |

The save test excludes loading, includes `fsync` and discards one warm-up
pair. The full replay includes loading, all signature and state checks,
and the final save. On that input the median elapsed time fell by 9.8% and
peak RSS went from 759.49 to 748.77 MB. The 64-block run on a different
guest went the other way. Streaming took 13.3% longer and used more CPU
time in all four pairs. During that run the one-minute host load average
rose from 9.68 to 27.87. Peak RSS was about 877 MB for both builds.
After load fell, the same guest ran the save test and repeated the
64-block comparison with the same binaries and inputs. Streaming won
all four repeat pairs. Across both runs the two builds split the eight
wins evenly. The most repeatable improvement was in writing checkpoints.

In [four pairs against Rattle](results/mainnet-15982656-stream-rattle-8cpu-x86_64.jsonl)
on the **64-block** mainnet range, streaming C++ took 15.283 s and Rattle
14.415 s. C++ won one pair and used less memory in all four (876.35 versus
1,148.43 MB median peak RSS). C++ used 75.62 CPU seconds versus 44.79 for
Rattle. Both commands rejected the substituted signature and all eight
states matched the expected SigP state. This comparison used a separate
guest from the 33-block test.

A second experiment wrote plain validator fields directly into a scratch
buffer with the same 4,096-record limit. This [packing trial](results/mainnet-15976032-pack-8cpu-x86_64.jsonl)
used the streaming build as its baseline. The packing variant
(`aea8e497ac98`) saved the 15,976,032 checkpoint in 1.576 s versus
1.625 s for streaming, winning four of six pairs. This difference was
small relative to variation between runs.

On [the same mainnet blocks against Rattle](results/mainnet-15982656-pack-rattle-8cpu-x86_64.jsonl),
the packed writer took 12.680 s versus 12.925 s for Rattle and finished
first in three of four pairs. CPU time favored Rattle in every pair
(41.80 s versus 64.35 s). Peak RSS favored C++ in every pair (876.71
versus 1,153.85 MB). This is a narrow wall-time lead on one shared VM.

An [eight-pair repeat](results/mainnet-15982656-pack-rattle-8pairs-8cpu-x86_64.jsonl)
with identical inputs, CPU affinity and binaries gave 12.908 s versus
13.162 s. C++ won seven pairs. The table at the top uses the medians of
all 12 individual samples for each command. Elapsed times ranged from
12.43 to 14.82 s for C++ and 12.76 to 14.90 s for Rattle. Across the
12 pairs, Rattle used less CPU time in every pair and C++ used less peak
memory in every pair. All 24 outputs matched the independent SigP state.

### Reusing identical validator fields

For consecutive validators within a page, the [SSZ implementation](../src/hash.cpp) can reuse a pair hash when both fields match. It also reuses the epoch subtree when both epoch pairs match. Each validator still has its own public key and withdrawal credentials in the tree. The production builds on each host differed only in the hash object. The baseline uses the `src/hash.cpp` from `2993d5f`.

| Host and measurement | Baseline median | Reuse median | Pairs where reuse finished faster |
| --- | ---: | ---: | ---: |
| [M3 Pro, load](results/leaf-load-arm64.jsonl) | 406.15 ms | 325.42 ms | 12 of 12 |
| [Xeon VM, load](results/leaf-load-x86_64.jsonl) | 1,068.64 ms | 1,023.16 ms | 5 of 8 |
| [M3 Pro, signed replay](results/leaf-signed-arm64.jsonl) | 9.131 s | 9.962 s | 5 of 6 |
| [Xeon VM, signed replay](results/leaf-signed-x86_64.jsonl) | 8.289 s | 8.191 s | 3 of 4 |

The load rows measure the client's `load_s` for the [mainnet checkpoint](#captured-chains) at 15,976,032. The [empty-slot tool](../tools/compare-epoch.py) compared both roots after advancing one slot, excluding a warm-up pair. Use six threads and 12 measured pairs on the Mac or 32 threads and eight pairs on the VM.

```sh
python3 -B tools/compare-epoch.py build/beacon "$previous" "$config" "$state" 15976033 --threads 6 --pairs 12
```

The replay rows measure elapsed time for all 33 signed blocks through 15,976,065 using the [paired command](#repeat-a-comparison) with `--metrics --reference-label previous_cpp` and the same per-host thread counts. All 20 post-state SHA-256 digests were `004c5748a7ae24f91c4a34866a0c78471e872aabe30697e08c8be27071a64b46`. Each median uses the full sample for that build. A faster time in most individual pairs can coexist with a slower median under variable host load. Load time improved on both machines. The replay timings show no consistent overall speedup.

### Releasing caches before checkpoint output

On December 30 the M3 Pro ran six alternating pairs per reference with six threads and no excluded warm-up. Each replay covered mainnet slots 15,976,033 through 15,976,065. All 24 output files matched the saved state with SHA-256 `004c5748a7ae24f91c4a34866a0c78471e872aabe30697e08c8be27071a64b46`. Each row gives medians for C++ revision `a6778d8` and its reference. The [comparison tool](../tools/compare.py) measures peak resident memory for each child separately via `wait4`.

| Reference | C++ time | Reference time | C++ peak bytes | Reference peak bytes | Pairs faster for C++ |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Previous C++ at a3f8171](results/offline-output-previous-arm64.jsonl) | 10.765 s | 12.409 s | 869,179,392 | 1,079,918,592 | 4 of 6 |
| [eth-cl-rattle at 32df904](results/offline-output-rattle-arm64.jsonl) | 8.300 s | 7.602 s | 871,104,512 | 1,600,438,272 | 2 of 6 |

The offline command now releases its validation caches before allocating the output buffer. Peak memory fell in every pair, with a 19.5% lower median than the prior C++ build. C++ used 45.6% less peak memory than Rattle and achieved 0.92× its throughput. Other work ran on the same Mac. The same executable took substantially different times in the two series, so the timings provide limited evidence of a speed change.

A [separate comparison](results/offline-output-load-arm64.jsonl) advanced one empty slot without writing a checkpoint. Twenty alternating pairs after one warm-up pair gave median load times of 339.3 ms for C++ and 332.1 ms for the earlier build. Both used approximately 749 MB at peak. The cache release applies only when an offline run writes a checkpoint. A running follower keeps the caches.

To repeat the signed runs, add `--metrics --threads 6 --runs 6` to the [comparison command](#repeat-a-comparison). Use `--reference-label previous_cpp` for the earlier binary. For the one-slot control use the epoch command below with slot `15976033` and `--pairs 20`.

### Applying epoch rewards

The Altair and later transition now applies the source, target, head and inactivity deltas to a staged balance vector in that order. It avoids storing all eight full-registry reward and penalty vectors during normal replay. The [reward API](REST.md#attestation-rewards) still computes the individual components on demand.

The [empty-slot benchmark](../tools/compare-epoch.py) advances a checkpoint through 32 slots and one epoch transition. It compares both terminal roots on every run. The table uses alternating pairs of fresh processes, excluding one warm-up pair. Each cell shows medians for revision `8673908` followed by the updated client.

| Capture and workers | Processing after load | Wall time including load | Peak RSS in bytes | Pairs with faster processing |
| --- | ---: | ---: | ---: | ---: |
| [Mainnet 15,976,032, M3 Pro, 6](results/rewards-epoch-arm64.jsonl) | 307.1 → 238.2 ms | 776.4 → 715.2 ms | 1,138,343,936 → 845,971,456 | 10/10 |
| [Hoodi 4,637,632, Xeon VM, 10](results/rewards-epoch-x86-64.jsonl) | 992.6 → 686.0 ms | 2,024.9 → 1,736.5 ms | 546,340,864 → 546,289,664 | 7/8 |

Processing throughput rose by 1.29× on the Mac and 1.45× on the VM. Peak RSS fell by 25.7% on the Mac and remained nearly unchanged on the VM. Empty slots exclude signature checks on new blocks and do not model live sync.

The separate signed replay ran 33 mainnet blocks through slot 15,976,065 with 11 workers. All 24 runs wrote matching SSZ. In [six paired runs against the previous C++ build](results/rewards-previous-cpp-arm64.jsonl), median wall time fell from 6.940 s to 6.085 s. In [another six pairs against eth-cl-rattle](results/rewards-rattle-arm64.jsonl), C++ took 8.310 s and Rattle took 7.456 s. Rattle finished first in all six pairs. Wall times varied substantially on this shared Mac. Compare clients within each paired run.

```sh
python3 -B tools/compare-epoch.py build/beacon "$before" "$config" "$anchor" 15976064 \
  --threads 6 --pairs 10
python3 -B tools/compare.py --reference-label previous_cpp --threads 11 --runs 6 \
  --expected "$latest" build/beacon "$before" "$config" "$anchor" \
  "$blocks"/1597603[3-9].ssz "$blocks"/159760[45]?.ssz "$blocks"/1597606[0-5].ssz
```

### Signed Orb replay with batched SSZ hashing

On December 30 the M3 Pro replayed 177 signed Izar blocks and 176 envelopes from genesis through slot 192, with six threads per client. All 32 timed processes matched the [reference state](ORBIT.md) with SHA-256 `d61035ebcd2e680825d88af9786d353a1d3286b5b44e468917d510749590739e`. Each comparison excluded one warm-up pair and timed eight alternating pairs.

| Reference | C++ median | Reference median | Throughput ratio | Pairs faster for C++ |
| --- | ---: | ---: | ---: | ---: |
| [Earlier C++ at 061293e](results/izar-replay-previous.jsonl) | 1.150 s | 1.188 s | 1.03× | 5 of 8 |
| [eth-cl-rattle at 32df904](results/izar-replay-rattle.jsonl) | 0.757 s | 1.490 s | 1.97× | 8 of 8 |

The two rows were separate runs on a shared machine. The same C++ binary took substantially different times between runs. Compare only within a row. The earlier C++ comparison showed a small, inconsistent change in full replay time. The larger gains in the decoder test apply to that part of processing. The Rattle comparison covers this Orb prefix with execution disabled.

To reproduce, use the [comparison command](#repeat-a-comparison) with `--threads 6 --runs 8`, the Orb config and genesis, `--payload-dir` pointing to the envelopes, and `--expected` pointing to the saved slot-192 state. Supply the [177 occupied slots](../tests/orbit.py) in numerical order. Add `--reference-label previous_cpp` when using the earlier C++ binary as the reference.

### Sharing Izar attesting sets

On a shared M3 Pro, [four alternating pairs](results/attesting-sets-arm64.jsonl) compared the same two-thread signed replay before and after sharing unchanged core and orbit indices and caching their SSZ pages. The process ran from genesis through slot 192 with the 177 blocks and 176 envelopes above. All eight outputs matched the saved state. Each pair started fresh processes with 15 seconds between pairs. Wall time includes file reads, verification and writing the post-state. The subsequent SHA-256 comparison is outside the timer.

| Median | Before | After | Pairs improved |
| --- | ---: | ---: | ---: |
| Wall time | 1.712 s | 1.445 s | 3 of 4 |
| Process CPU time | 2.187 s | 2.040 s | 4 of 4 |

The host was running other builds. The fourth wall-time pair favored the previous version. Peak resident memory improved in two pairs and worsened in two. To repeat, use the same comparison inputs as above with `--threads 2 --runs 4` and the previous C++ binary.

### Four-thread signed Orb replay against Rattle

We repeated the slot-192 test on the shared M3 Pro after the Izar attesting-set change, before any RANDAO storage changes. We excluded [one warm-up pair](results/izar-cpu-warm-arm64.jsonl) and ran [eight alternating pairs](results/izar-cpu-arm64.jsonl). Both clients used four threads. All 18 processes matched the same saved SSZ post-state. Background builds affected elapsed times.

| Measurement | C++ median | eth-cl-rattle 32df904 median | Pairs lower for C++ |
| --- | ---: | ---: | ---: |
| Wall time | 1.225 s | 2.768 s | 8 of 8 |
| Process CPU time | 2.115 s | 3.829 s | 8 of 8 |
| Peak resident bytes | 63,881,216 | 61,480,960 | 1 of 8 |

The ratio of wall-time medians was 2.26× on this signed prefix with execution disabled. Rattle usually used less peak memory. This comparison covers only those two binaries on the saved Orb history. Repeat with the [same signed inputs](#signed-orb-replay-with-batched-ssz-hashing) and `--threads 4 --runs 8 --metrics`.

### Signed mainnet replay after the cache change

On an M3 Pro with six threads, the C++ client processed 33 mainnet blocks in a median **6.073 seconds**. Rattle took **5.317 seconds** in the same three pairs. Relative throughput was **0.88×**. All post-states matched the saved reference. The third pair took 9.020 seconds and 7.508 seconds respectively while the machine was busy. All three samples are included in the [C++ and Rattle log](results/mainnet-cache-rattle.jsonl).

Using all 11 hardware threads on the same Mac, [five more alternating pairs](results/mainnet-11.jsonl) measured median wall times of **5.145 seconds** for C++ and **4.358 seconds** for Rattle. Relative throughput was **0.85×**. All ten outputs matched the independently saved post-state. This run used the updated Engine client with execution disabled, the same signed blocks and the same mainnet configuration.

A separate comparison used the same inputs and alternated two C++ builds. Each build starts from the same trusted checkpoint. The following labels are the first ten hexadecimal digits of the executable SHA-256 digests.

| C++ build | Median elapsed time, three pairs | Peak resident memory, one separate run |
| --- | ---: | ---: |
| Before, `69c8707998` | 6.379 s | 1,793,736,704 bytes |
| After, `73f57e8ad6` | 6.040 s | 1,505,460,224 bytes |

The [paired C++ runs](results/mainnet-cache-paired.jsonl) measured **5.6% higher throughput**. The comparison harness called the earlier C++ binary as its second program. Its entries are labeled `baseline` in this log. The [memory observations](results/mainnet-cache-rss.jsonl) from macOS `time -lp` show a **16.1% reduction** in peak resident memory, about 275 MiB. The two memory runs used different background loads. They supply no wall-time comparison.

Sampling showed most CPU time in first-use public key decoding and subgroup checks. The updated executable packs verified points by first use, checks cached keys against the registry, distributes small groups of cold keys dynamically among workers and sizes the checkpoint buffer before writing. Individual blst subgroup checks remain enabled. Rattle also has a batch path in `crates/bls/src/signatures.rs`.

### Encoding a pre-Izar validator registry

The writer reserves output space once and encodes fixed-width rows in groups of eight for registries of at least 128 entries. Each row follows the schema's field order, including its single canonical boolean byte. Izar keeps the generic writer. The mainnet test encoded 2,428,004 validators into 293,788,484 bytes and the Hoodi test encoded 1,737,066 into 210,184,986 bytes.

The registry test alternates two encoders in one process with a reserved output buffer. The reference encodes one validator at a time. Every run compares all bytes outside the timer. The checkpoint test alternates two executables with six threads and measures `process_s` after loading each state, including writing and syncing a fresh file. It verifies every output digest and checks agreement on the state root. Both tests discard one warm-up pair.

| Host and slot | Test | Reference median | Eight-row median | Relative throughput | Faster pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| M3 Pro, mainnet 15,976,032 | [Registry](results/registry-short-arm64.jsonl) | 133.261 ms | 14.901 ms | 8.94× | 10/10 |
| M3 Pro, mainnet 15,976,065 | [Checkpoint](results/checkpoint-short-arm64.jsonl) | 208.332 ms | 167.972 ms | 1.24× | 7/10 |
| Xeon VM, Hoodi 4,637,632 | [Registry](results/registry-short-x86_64.jsonl) | 70.512 ms | 63.195 ms | 1.12× | 9/10 |
| Xeon VM, Hoodi 4,637,632 | [Checkpoint](results/checkpoint-short-x86_64.jsonl) | 988.218 ms | 937.084 ms | 1.05× | 10/10 |

An earlier prototype used 128 rows per resize. The [Mac registry test](results/registry-mainnet-arm64.jsonl) was faster at 11.720 ms, but [Hoodi on GCC](results/registry-hoodi-x86_64.jsonl) regressed from 50.841 ms to 61.430 ms in all ten pairs. That result prompted the shorter batches. The prototype's [Hoodi checkpoint](results/checkpoint-hoodi-x86_64.jsonl) took 957.904 ms compared with 992.302 ms. The [first mainnet checkpoint test](results/checkpoint-mainnet-arm64.jsonl) regressed from 211.203 ms to 502.182 ms. A [separate repeat](results/checkpoint-mainnet-repeat.jsonl) with the same binaries improved from 198.845 ms to 150.407 ms. The checkpoint tests include storage latency and ran under changing background load. The Hoodi scalar median also varied between runs, from 50.841 ms to 70.512 ms. Compare each writer with its paired reference. Neither run isolates the effect of changing the batch size on its own.

For the full-process comparison, each executable replayed 33 signed mainnet blocks from 15,976,033 through 15,976,065 and wrote a byte-identical final state. The Mac reference was C++ `ea01df9666` or Rattle `ee437b9ef7`. These separate paired runs show why the registry speedup alone cannot predict client performance.

| C++ candidate | Reference and threads | Reference median | C++ median | Relative throughput | Faster pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| Eight rows `1fb823355b` | [Earlier C++, 11](results/registry-short-previous_cpp.jsonl) | 7.578 s | 7.078 s | 1.07× | 3/4 |
| Eight rows `1fb823355b` | [Rattle, 11](results/registry-short-rattle.jsonl) | 6.457 s | 7.938 s | 0.81× | 0/4 |
| Prototype `66163b893d` | [Earlier C++, 6](results/registry-replay-6.jsonl) | 8.328 s | 7.799 s | 1.07× | 4/6 |
| Prototype `66163b893d` | [Earlier C++, 11](results/registry-replay-11.jsonl) | 6.686 s | 6.919 s | 0.97× | 2/5 |
| Prototype `66163b893d` | [Rattle, 11](results/registry-rattle-11.jsonl) | 5.749 s | 7.094 s | 0.81× | 2/5 |

To repeat the encoding measurements, set `config`, `anchor` and `latest` to the chain configuration and uncompressed states. Set `before` to a saved reference executable.

```sh
make -j6 build/beacon build/registry-bench
build/registry-bench "$config" "$anchor"
python3 -B tools/compare-checkpoint.py build/beacon "$before" "$config" "$latest" --threads 6 --pairs 10
```

### Earlier comparisons against eth-cl-rattle

These samples predate the cache change. Each row is a separate paired experiment. The table identifies the C++ executable by the same digest prefix convention.

| Network and blocks | C++ build | Machine | Threads | Pairs | C++ median | eth-cl-rattle median | Relative throughput |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| [Mainnet, 33](results/mainnet-latest.jsonl) | `69c8707998` | M3 Pro | 6 | 3 | 6.242 s | 5.217 s | 0.84× |
| [Orbit devnet 1, 177](results/orbit-latest.jsonl) | `69c8707998` | M3 Pro | 6 | 5 | 0.790 s | 1.403 s | 1.78× |
| [Mainnet, 33](results/mainnet-arm.jsonl) | `ed03973c0e` | M3 Pro | 6 | 3 | 6.537 s | 5.234 s | 0.80× |
| [Hegota devnet 0, 972](results/hegota-arm.jsonl) | `ed03973c0e` | M3 Pro | 6 | 5 | 3.600 s | 5.487 s | 1.52× |
| [Orbit devnet 1, 177](results/orbit-arm.jsonl) | `ee9bbf44c3` | M3 Pro | 6 | 5 | 0.748 s | 1.390 s | 1.86× |
| [Hoodi, 403](results/release-hoodi.jsonl) | `08d47de7c9` | Xeon VM | 24 | 3 | 53.387 s | 45.182 s | 0.85× |
| [Sepolia, 423](results/release-sepolia.jsonl) | `08d47de7c9` | Xeon VM | 24 | 3 | 8.505 s | 9.688 s | 1.14× |
| [Hoodi, first 48](results/short-hoodi.jsonl) | `08d47de7c9` | Xeon VM | 12 | 3 | 26.191 s | 26.397 s | 1.01× |
| [Sepolia, first 48](results/short-sepolia.jsonl) | `08d47de7c9` | Xeon VM | 12 | 3 | 1.248 s | 1.047 s | 0.84× |

The Mac used Apple Silicon and macOS ARM64. The mainnet reference was a Cargo release build of [eth-cl-rattle 32df904](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05) with the upstream revision unchanged. The Hegota build applied its two upstream devnet patches. The Hegota run checks signed envelopes and execution hashes. All ten output files matched the independently saved checkpoint digest. The profile is specific to that devnet. C++ executable `ed03973c0e` used commit `700d56e`. The [Orbit replays](ORBIT.md) include Izar signature checks and 176 envelopes. The timing excludes the separate execution replay.

The shared Linux machine reported 32 vCPUs, Intel Xeon at 2.20 GHz and GCC 13.3. The Linux reference binary identified itself as eth-cl-rattle v0.5.3. The Linux measurements used the transition build from the initial port before the envelope hash verifier landed. Both programs processed Gloas blocks without separate envelopes. Other workloads were active. C++ Hoodi runs ranged from 41.7 to 73.1 seconds. That spread precludes a reliable ranking from this sample. The Mac and VM workloads are different and should be compared only within a row.

The timing logs record the machine platform, binary digests, input anchor digest, block range, timing of every process and output digest. No other client has been timed under this protocol.

### Repeat a comparison

On Linux and macOS, `--metrics` records each child process's user and system CPU seconds, their sum, elapsed seconds and peak resident bytes. CPU time sums work across threads and can exceed wall time. The summary counts paired observations where each client used less time or memory, with ties listed separately. It reports internal loading and processing times only when both programs supply them. Every run requires identical post-state bytes by SHA-256 comparison. Use `--expected` with an independent SSZ checkpoint to check the first output as well.

```sh
taskset -c 0-7 python3 -B tools/compare.py --runs 4 --threads 8 --metrics \
  --expected expected.ssz --signature-control build/beacon "$RATTLE" \
  config.yaml start.ssz blocks/*.ssz
```

On Linux, the example pins both processes to CPUs 0–7. Add
`--payload-dir envelopes` when replaying signed envelopes. The optional
`--signature-control` requires a saved post-state and at least two
uncompressed signed blocks of the same signature layout. It replaces only
the first block's proposer signature with the second block's. Each command
must exit with status 1 and report a signature error before any timings
are recorded. The control omits `--out` for both beacon commands because a
failed Rattle transition can leave an intermediate SSZ file.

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
| [Orb live follower](results/orb-live.txt) | 7,488–7,648 | 154 | 152 | Three saved states matched the public API byte for byte |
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

### Fresh client commands on the Xeon VM

[Raw measurements and input digests](results/fulu-commands.txt) cover 24 sequential invocations on the same Linux host with CPUs 0 through 31 available. The runner rotates the starting client on each repetition. Each entry is the median elapsed time of three new processes on one Fulu block. Both inputs start from the same state at slot 13,168,020. The second input omits one in a hundred signers.

| Command | Full participation | Partial participation | Correctness check |
| --- | ---: | ---: | --- |
| C++ differential | 3.624 s | 3.585 s | Encode the entire post-state and compare to the Lighthouse reference in process |
| Lighthouse lcli v8.3.3 | 14.744 s | 14.907 s | Write SSZ and compare its SHA-256 to the reference |
| Prysm pcli | 28.015 s | 27.957 s | Supply the expected state and compare the reported state root to C++ |
| Teku 26.12.0 | 36.105 s | 35.922 s | Write SSZ and compare its SHA-256 to the reference |

C++ completed these standalone commands fastest. The timer includes process startup, initial caches and file I/O. Lighthouse and Teku also include Docker startup with local images and networking disabled. The hash checks on their output files run outside the timer. C++ uses up to 16 workers by default. Other clients choose their own thread counts. Input files may be in the OS page cache. Each tool handles validation, caching and output differently. These numbers cannot rank sustained block processing, live sync or end-to-end client performance.

Nimbus ncli also produced matching state files for both blocks. It reported that BLS validation was disabled, so it is excluded from the timing table. The local Prysm source checkout was at `6272efe84ef5af291952f648574fc6efa2abe73c`. The exact pcli binary SHA-256 was `0a7dc0f1286d8fa34fadfcfc150607f65ea3b90c82d18ff1b63b022b7acb2c3c` and the C++ comparison binary was `6c233f30ac860f2f3f1d9ddddddd181fed1c419761305752b46e8d53ef89e51e`.

To repeat the comparison on Linux, supply the input folder with `state_before.ssz`, both block files and both expected Lighthouse post-states as named in the log. Install the two container images locally and pass the path to pcli. Adjust `--cpus` for a smaller machine.

```sh
make build/differential
python3 tools/compare-clients.py "$CASES" "$PCLI" --runs 3
python3 tools/compare-clients.py "$CASES" "$PCLI" --runs 3 --partial
```

### Signed mainnet block 15,976,033

[The complete run](results/mainnet-15976033-x86_64.jsonl) uses a public Fulu block and a 341 MB mainnet pre-state. All five standalone transition commands reached the expected post-state. Four produced identical SSZ and Prysm reported the same root. For the control, the [runner](../tools/compare-mainnet.py) substitutes the genuine signature from the next block without changing the message. C++, Lighthouse, Teku and Nimbus exited with a signature diagnostic and no output bytes. This pcli invocation returned the expected state root again, so it received no timing entry. This result concerns that particular CLI invocation. It says nothing about how a live Prysm node admits blocks.

| Standalone command | Median | Observed range |
| --- | ---: | ---: |
| C++ beacon, `f271c4ab80` | 3.488 s | 3.481–5.891 s |
| Nimbus ncli | 20.915 s | 20.615–31.033 s |
| Teku 26.12.0 | 34.860 s | 30.689–52.312 s |
| Lighthouse lcli v8.3.3 | 47.800 s | 34.741–66.844 s |

The Linux VM exposed CPUs 0–31. The runner used a new process for each invocation, one successful warm-up, one signature control and four timed rounds rotating the starting client. Timings include startup, loading the checkpoint, checking a single block and writing full state SSZ. The script checked its SHA-256 after stopping the timer. Teku and Lighthouse include local Docker startup. C++ used 32 threads. The other commands used their own defaults within the same CPU set. There was substantial variation across rounds. This measures the latency of these specific commands and cannot establish relative sustained sync speed or validator performance.

A [second run](results/mainnet-15976033-repeat-x86_64.jsonl) used the C++ executable with SHA-256 prefix `ee38a7d2b824`. The input files, CPU set, other four executables or images and signature control outcomes matched the first run. All 16 timed outputs matched the same expected SSZ digest.

| Standalone command | Median | Observed range |
| --- | ---: | ---: |
| C++ beacon | 3.339 s | 3.262–3.403 s |
| Nimbus ncli | 20.483 s | 20.249–20.595 s |
| Teku 26.12.0 | 30.615 s | 30.093–30.837 s |
| Lighthouse lcli v8.3.3 | 36.291 s | 35.748–36.893 s |

The [eight-CPU run](results/mainnet-15976033-8cpu-x86_64.jsonl) used
C++ `415e63ee0a34`, the same four upstream binaries or images, and
the same inputs. All five warm-ups matched the reference and the same
four commands qualified. All 16 timed outputs matched the pinned SSZ
digest. Four rotating rounds on CPUs 0–7 gave the following times.

| Standalone command | Median | Observed range |
| --- | ---: | ---: |
| C++ beacon, eight threads | 4.400 s | 3.761–5.215 s |
| Nimbus ncli | 20.712 s | 20.572–21.091 s |
| Teku 26.12.0 | 31.538 s | 30.926–56.072 s |
| Lighthouse lcli v8.3.3 | 57.097 s | 48.467–78.606 s |

The 341 MB starting state, process startup and full state write make this
a latency test. The two Docker commands include container startup. The
large differences between samples on this shared VM also limit conclusions.
Use `taskset -c 0-7` before the Python command below for this CPU set.

The [repeat with the checkpoint reader](results/mainnet-15976033-read-8cpu-x86_64.jsonl)
used `a518c7fd2b5a` with the same fixtures, reference binaries and CPU set.
The same four commands qualified and all 16 timed SSZ files matched.
See [the four medians and ranges](PERFORMANCE-COVERAGE.md#one-signed-mainnet-block).
The shared guest's load changed across runs. Use the paired C++ results
above to assess the effect of the checkpoint reader.

Use the initial public checkpoint described [above](#captured-chains) as `anchor.ssz`, the matching mainnet `config.yaml` and the uncompressed signed blocks `15976033.ssz` and `15976034.ssz`. The runner checks four input digests. It needs local Docker images and native pcli and ncli binaries. The log identifies each executable or image by digest. The Nimbus source checkout was `51b25eb399f41c94937527c93669affba5664332`. The signature control determines which commands qualify here independently of the earlier synthetic comparison.

```sh
make build/beacon
python3 -B tools/compare-mainnet.py "$MAINNET_CASE" --cpp build/beacon \
  --prysm "$PCLI" --nimbus "$NCLI" --runs 4
python3 -B tests/compare_mainnet.py
```

## Official cases

[Consensus and client fixtures](CONFORMANCE.md) lists the 96,365 release cases, 1,587 supplemental cases, client-specific checks, known differences and reproduction commands. The earlier timing runs in this document used smaller test selections. Instrumented builds cover the C++ translation units. The separately built C dependencies are outside that instrumentation.
