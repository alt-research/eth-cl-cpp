# Offline Orb integration checks

Run the 41 core suites from the repository root with Python 3.9 or newer on macOS or Linux. The driver needs prebuilt clients and saved public inputs. It makes no downloads, opens no validator keystores and signs no messages for the network. The HTTP tests bind to ephemeral loopback ports. Tests that execute transactions use a disposable local `eth-cpp` with its own database and temporary Engine authentication file. Protocol tests also use mock Engines.

```sh
make -j6 orb-tests
tools/check-orb.py \
  --build build \
  --execution ../eth-c++/build/eth-cpp \
  --cache build/orb-devnet-1 \
  --devnet ../eth-cl-refs/devnet \
  --snapshot build/public-orb \
  --ptc build/public-ptc \
  --next build/public-next
```

Use only public fixture directories. Paths are relative to the directory where you invoke the command.

## Verified coverage on December 30, 2026

The [latest run](results/orb-e511a46-71-suites.json) at
[`e511a46`](https://github.com/jiayaoqijia/eth-cl-cpp/commit/e511a466285d02f3baea1468917e5f9ffc73716b)
passed 71 of 71 suites in 299.51 seconds. All suites ran from scratch.
The report contains binary digests and individual durations. It includes
the new HTTP retry cases for prefetched envelopes and columns, fallback
order, failed publication and Engine submission counts. A separate
[checkpoint test](ENGINE-CHECKPOINT.md) accepted the canonical child
and rejected a retained sibling on a disposable eth-cpp database.

A GCP run with native Bogota `eth-cpp`, public Orb snapshots, v1.7.3
vectors, the blob fixture, saved public columns and a Go libp2p responder
passed all 71 selected offline suites in 302.01 seconds. The runner used
five concurrent suites and two workers per replay, with zero cached test
results. The C++ beacon executable had SHA-256
`de82b6fe11e039c2526fcc1b9450360f07c90e1fdad27e1dc1a6abda3dd8adaa`.
This run preceded the additional by-root HTTP retry cases.

On a Linux x86-64 GCP guest, revision `1c36639` passed the 41 core suites
and 26 additional suites in two disjoint runs (27 and 40, zero cached).
Across the two runs, inputs included the files above, consensus v1.7.3
vectors, the trusted setup, the Hegota devnet 0 capture and native Bogota
`eth-cpp` at `7e02472` with its blob fixture. The execution binary had
SHA-256 `56a89af5e67b7c92c030cedc293f14c53587edb014dd988a229f7e2678814678`.
The follower checked both restarts and reached Orb slot 192 with canonical
execution block 175 and pending block 176.

The extra suites covered column construction, recovery, retrieval and
serving, gossip, alternate peers, REST follow, light requests, Hegota
fork choice, payload construction and blob handling. All duties and
inclusions here used historical inputs. Live validator participation
requires separate evidence.

With the same execution binary, a second GCP run passed five suites over
the [loopback libp2p bridge](RANGE-CLI.md#independent-libp2p-transport-check).
These were `range_engine`, `head_engine`, `resume_engine`, `range_light`
and `backfill_peer`. The bridge used the pinned Prysm dependency graph
and Go 1.26.10. Both endpoints ran on one guest. This exercised TCP,
Noise and Yamux through Go while the C++ processes handled protocol
negotiation and consensus data.

A separate run of those five suites plus `range_columns` passed with the
[native C++ requester](LIBP2P.md) and a Go responder. Build the responder
with `make build/libp2p-native PRYSM=../eth-cl-refs/prysm` and add
`--native-libp2p build/libp2p-native --only range_engine head_engine resume_engine range_light backfill_peer range_columns`
after specifying the execution binary, `--vectors`, `--columns` and `--setup`
in the runner. This exercises Yamux preference, Mplex fallback, signed
peer selection and reconnecting from a saved checkpoint. Use only one
of `--libp2p` and `--native-libp2p` per run.

## Required inputs

| Input | Required contents |
| --- | --- |
| `--build` | Directory containing the executables from `make orb-tests`. Defaults to `build`. |
| `--execution` | Local `eth-cpp` executable supporting `serve --orbit`. |
| `--cache` | [Orb prefix capture](ORBIT.md), including `cl/config.yaml`, `cl/genesis.ssz`, `blocks/`, `envelopes/` and `execution/genesis-spec.json`. |
| `--devnet` | [Fulu to Gloas capture](DESIGN.md) with its network config, states, 39 blocks and envelopes. |
| `--snapshot` | Combined public [duty and vote snapshot](ORB-VALIDATOR.md) from `tests/orb_snapshot.py`, including at least one sampled duty. |
| `--ptc`, `--next` | Independent saved response directories from the PTC and next-epoch checks in the [attester guide](ORB-VALIDATOR.md). |

## What runs

The `branch_gossip` suite compares [gossip packet replay](BRANCH-REPLAY.md#replaying-gossip-packets) with direct SSZ import and a real disposable eth-cpp chain. It also checks a synthetic digest rotation, malformed packets, duplicate handling and the delivery time of individual votes. Pass `--vectors` to add `branch_payload_gossip`, `branch_aggregate_gossip` and `branch_slashing_gossip`. The latter two also check head changes between signed Fulu siblings. The same flag adds `branch_operations_gossip` for signed proposer slashings, withdrawal credential changes, sync messages and contributions.

- `orbit_engine`, `orbit_follow` and `orbit_pending` check authenticated imports, persisted execution labels, restarts and missing envelopes.
- `watch_retry` tests a transient HTTP 404 for a payload selected by its child. Watch mode and one-shot replay with `--retry-envelopes` retry the same root after delays of 250, 750 and 2,000 ms. A missing terminal envelope stays pending. The [by-root server error tests](FOLLOW-PEERS.md#retrieval-and-verification) check recovery from HTTP 500 without duplicate Engine submissions and a bounded stop after repeated 503 responses. A persistent failure or invalid envelope stops the range before checkpoint publication or an Engine fork-choice update. Historical target checks reject wrong slots and headers marked noncanonical, optimistic or unfinalized.
- `network`, `bogota_engine` and `rest` cover HTTP behavior, malformed inputs, checkpoint preservation, Engine version boundaries and read-only Beacon responses.
- `rest_events` checks [head and finality streams](REST.md#follow-events) during signed checkpoint updates. `rest_engine` checks [execution verdicts](REST-ENGINE.md#offline-regression) and retention against an authenticated mock, including an Orb skipped bid.
- `orb_probe_empty` checks [historical data roots](ORB-VALIDATOR.md#offline-historical-vote-checks) through the missed slots at 131 and 132, the Empty parent at 133 and the Full parent at 134.
- `orb_attester`, `orb_probe`, `orb_schedule`, `orb_next` and `orb_ptc` verify duties, unsigned vote preparation and altered public fixtures.
- `attestation_data` exercises [unsigned fork-choice votes](ORB-VALIDATOR.md#unsigned-votes-for-skipped-slots) with scripted execution verdicts. `attestation_engine` repeats the signed prefix with a real Engine and checks all 32 execution hashes after restarting it.
- `prune` compares [full and compacted stores](PRUNING.md). `branch_replay` compares all 192 [fork-choice observations](BRANCH-REPLAY.md) with the signed Orb history and checks the persisted execution branch on a disposable eth-cpp instance.
- `branch_devnet` checks Fulu and Gloas separately against the signed 39-block devnet capture and a loopback Engine mock. `rest_rewards` compares [attestation rewards](REST.md#attestation-rewards) to effective balances, participation flags and actual epoch balance changes on that capture and the Orb prefix.
- `rest_block_rewards` checks [block proposer rewards](REST.md#block-rewards) against public balance changes and verifies that unavailable or altered archive files cannot serve a cached result.
- `orb_missed_anchor` checks `--post-block-state` recovery through missed slots using a [saved post-block state](MISSED-ANCHOR.md).
- `archive_store` checks publication, recovery, missed slots and delayed envelopes in the [verified archive](ARCHIVE.md).
- `ptc_prepare` checks payload timeliness votes using verified blocks, envelopes and test observations.
- `range_engine` and `head_engine` check forward range and backward ancestry sync over local Unix streams between separate C++ processes with authenticated payload validation and an eth-cpp restart. `resume_engine` starts from slot 130, crosses two skipped slots and checks the selected parent envelope. Pass `--libp2p build/libp2p-peer` for the [independent loopback transport check](RANGE-CLI.md#independent-libp2p-transport-check).
- `ptc_pool` checks the absence of embedded payload votes in signed Izar blocks and reconstructs seat assignments.
- `archive_req` and `range_sync` exchange framed blocks and envelopes with a local archive.
- `backfill` and `backfill_cli` verify [historical envelopes](BACKFILL.md) with canonical children and later Gloas and Izar registries. `backfill_peer` checks a descending walk over negotiated streams and the exact roots requested for selected bids. Add `--libp2p build/libp2p-peer` to exercise the loopback transport.
- `izar_pool` rebuilds attestation groups and checks their serialized bytes against the signed blocks.
- `izar_proposal` [reconstructs unsigned proposals](IZAR-PROPOSAL.md) and verifies their signing roots against 177 signed Orb blocks.
- `proposal_cli` checks the [offline builder](PROPOSAL-CLI.md) with full and skipped parents. `self_build` checks the [payload to bid conversion](SELF-BUILD.md) on Orb and Gloas.
- `izar_envelope` [assembles execution payload envelopes](IZAR-ENVELOPE.md) from checked blocks and execution requests and verifies the archived signatures.
- `inclusion` checks signed Izar votes, participant bits and branch anchors. It repeats the audit from an earlier signed checkpoint across missed slots, checks that a signed descendant closes the inclusion window and [compares 1,280 seats with REST committees and liveness](ORB-VALIDATOR.md#compare-the-rest-liveness-view).

The full run has 78 suites. Add the following options to the command above with the extended column capture to enable all 37 optional suites.

| Option | Additional checks |
| --- | --- |
| `--bogota` | `build_payload` checks V6 payload construction with a Bogota-capable eth-cpp. |
| `--blob-fixture ../eth-c++/tests/blob.json` | `build_blob` checks the [complete bundle](BUILD-PAYLOAD.md#blob-fixture) for a pinned transaction on disposable chain 31337. `get_blobs` checks [Engine retrieval](GET-BLOBS.md). `availability_engine` checks [availability recovery](AVAILABILITY-ENGINE.md) against two disposable execution clients. |
| `--vectors ../eth-cl-refs/vectors/tests` | `build_columns`, `recover_columns` and `column_responder` cover [production](BUILD-COLUMNS.md), [recovery](RECOVER-COLUMNS.md) and [serving](COLUMN-RESPONDER.md). `column_subset` verifies requested subsets using the minimal Gloas and Izar vectors. `light_req` and `range_light` check the four [light client protocols](LIGHT-REQ.md) and stream negotiation. `availability` combines [Engine cells and peer columns](AVAILABILITY.md). This also enables signed proposer and PTC vectors. |
| `--columns build/columns-7814` | `column_sync` uses the [public sidecars and parent state](COLUMN-SYNC.md#public-orb-check) to reconstruct Orb blobs. An extended capture with `parent-envelope.ssz` also enables `orbit_availability` and `range_columns` for the signed blocks at slots 7813 and 7814. `rest_blobs` recovers the [eight archived blobs](REST.md#blobs-from-archive-columns) from the 64 parity columns and from all 128 columns, and compares the response with `blobs.ssz`. |
| `--selection build/columns-8033` | `range_column_selection` checks [by-range and by-root column replies](../tests/range_column_selection.py) for a skipped bid at slot 8032 and a checked or pending envelope at 8033. |
| `--deposit build/columns-7814` | `deposit_check` verifies [pending deposit inclusion](DEPOSIT-CHECK.md) against the same public capture and the signed child at slot 7815. |
| `--hegota ../eth-cl-refs/hegota` | `branch_hegota` replays two [Heze checkpoints](BRANCH-REPLAY.md#heze-on-hegota-devnet-0) from the public devnet 0 history through slot 60371. |
| `--missed build/public-8416` | `branch_missed` checks the [missed Orb boundary](BRANCH-REPLAY.md#public-orb-gap-at-slot-8416) against public state history and verifies 192 sidecars with the KZG setup. `orb_probe_history` checks [unsigned historical votes](ORB-VALIDATOR.md#offline-historical-vote-checks) against 276 signed committee positions across this gap. |
| `--siblings build/peer-siblings` | `orbit_siblings` replays [two signed children of slot 8113](ORB-SIBLINGS.md) and compares with the finalized checkpoint at 8128. With `blocks/8096.ssz`, `branch_siblings` also imports both competing branches into one store in two arrival orders. |

With `--vectors`, `branch_bids_gossip` checks 49 upstream [preference and bid verdicts](BRANCH-REPLAY.md#replaying-gossip-packets) and 25 inactive-builder cases without overriding finality. With `--columns`, `rest_blobs` also checks which [data column sidecars](REST.md#data-column-sidecars) are available and compares filtered JSON and SSZ responses.

`--vectors` also runs `rest_fulu_columns` on the signed Fulu PeerDAS history and `branch_column_gossip` on Fulu and Izar messages. The latter uses up to four workers, capped by `--threads`. If `--missed` includes `state-8416.ssz`, it also checks a delivered Orb envelope against missing and malformed saved columns after receiving the complete subset via gossip.

The [blob gossip test](BRANCH-BLOB-GOSSIP.md) checks Deneb and Electra packets, complete sidecar lists and signed blocks with and without commitments. It uses [batch replay](BRANCH-BATCH.md) and includes standalone output comparisons.

With `--vectors` and `--cache`, `follow_peers` uses [alternate HTTP sources](FOLLOW-PEERS.md) to test block, envelope and column retrieval through the CLI and the live checkpoint server on loopback.

With those flags and the extended `--columns` capture, `rest_follow_data` checks [data served after a checkpoint advance](REST-FOLLOW-DATA.md) on Fulu and Orb.

The [continuous REST test](REST.md#follow-finalized-checkpoints) uses the Fulu fixture to update a running server while readers check SSZ. The `branch_fork_columns` test covers Fulu availability, Gloas and Heze signed envelopes, missed slots and a Gloas devnet bid with missing columns.

The same signed Fulu fixture drives `serve_fulu_columns`, `follow_fulu_columns` and `range_fulu_columns`. They check [sparse custody](COLUMN-RESPONDER.md#offline-checks), [HTTP verification before Engine submission](COLUMN-SYNC.md#check-columns-during-follow) and [peer retries with an exact byte budget](RANGE-CLI.md#fulu-range-check).
With `--native-libp2p`, the range suite also checks a partial response
from two custodians and replacement by a peer advertising all 128 groups.

Use the extracted consensus-spec-tests v1.7.3 tree. Blob and column tests default to the KZG setup at `.deps/c-kzg/src/trusted_setup.txt`. Override this with `--setup FILE`. The Beacon API suite verifies returned SSZ using the local `light` executable.

Focused runs require only the chosen executables and inputs. For example, to check the range client and responder with no execution server or validator captures, run

```sh
make -j6 build/archive-req-test build/range-sync-test
tools/check-orb.py --only archive_req range_sync --cache build/orb-devnet-1 --devnet ../eth-cl-refs/devnet
```

To check availability on the public Orb capture with just the `beacon` executable and no execution client, run

```sh
tools/check-orb.py --only orbit_availability --build build \
  --cache build/orb-devnet-1 --columns build/columns-7814 \
  --setup .deps/c-kzg/src/trusted_setup.txt
```

The `range_columns` suite checks 128 columns across both payloads, forward and backward sync, and rollback after failed requests. To run it with `beacon` and `range-sync` over the optional [Go libp2p bridge](RANGE-CLI.md#independent-libp2p-transport-check), use

```sh
tools/check-orb.py --only range_columns --build build \
  --cache build/orb-devnet-1 --columns build/columns-7814 \
  --setup .deps/c-kzg/src/trusted_setup.txt --libp2p build/libp2p-peer
```

Replace the bridge option with `--native-libp2p build/libp2p-native` to check the C++ requester over Yamux and Mplex. Omit both transport flags for the Unix stream test. All three modes run without an execution client. They require `cl/config.yaml` under `--cache` and six files under `--columns` named `parent.ssz`, `parent-envelope.ssz`, `parent-columns.ssz`, `block.ssz`, `envelope.ssz` and `columns.ssz`. The `orbit_availability` suite also uses `cl/genesis.ssz`, `blocks/1.ssz` and `envelopes/1.ssz` for its blob-free control.

The separate capture tool `tests/column_sync.py` accepts `--download --with-parent-columns` to include both parent responses in a new capture. A standard capture without the parent envelope continues to select just `column_sync` through `--columns`. Explicitly selecting either extended suite with `--only` requires the parent files.

The slot 8032–8033 selection check runs independently of `--columns`. Use the [saved public capture](COLUMN-RESPONDER.md#offline-checks), `beacon`, `range-sync`, the Orb configuration and the KZG setup.

```sh
tools/check-orb.py --only range_column_selection --build build \
  --cache build/orb-devnet-1 --selection build/columns-8033 \
  --setup .deps/c-kzg/src/trusted_setup.txt
```

The driver checks the pinned hashes of `cl/config.yaml` under `--cache` and five files under `--selection` named `parent.ssz`, `block.ssz`, `envelopes/8033.ssz`, `columns/8032.ssz` and `columns/8033.ssz`. Each column list contains index zero. The test simulates a pending head by removing the terminal envelope from a temporary archive. Requests by root still return both sidecars. Requests by range omit the skipped parent and return the child only while its envelope is verified.

All selected suites run even if one fails. Each gets a private temporary workspace. The driver prints elapsed time per suite and total wall time. It preserves combined output and errors in a unique run directory under `BUILD/orb-tests/`. Use `--logs DIR` to change the parent. A failure line identifies the relevant log.

### Loopback connection use

One busy macOS sanitizer run exhausted local TCP source ports. The REST test reported `EADDRNOTAVAIL` and the Bogota mock saw connection failures. Both passed in isolation once sockets drained. Five mock servers now use HTTP/1.1 with bounded idle reads and concurrent connections. This lets the client reuse each curl connection while other workers handle Engine calls or prefetches. The tests still check the same payloads, rejection paths and checkpoint bytes.

The following counts come from instrumenting the Python mock servers' handler setup and successful request parsing on the Mac. Both passes used the same release client, `--jobs 1 --threads 2` and identical fixtures. The first pass used the handlers at `513831e`. All five suites passed in both runs.

| Suite | Requests in each pass | Connections before | Connections after |
| --- | ---: | ---: | ---: |
| `network` | 1,639 | 1,639 | 87 |
| `orbit_follow` | 818 | 818 | 44 |
| `orbit_pending` | 273 | 273 | 19 |
| `bogota_engine` | 214 | 214 | 62 |
| `orb_missed_anchor` | 51 | 51 | 11 |
| Total | 2,995 | 2,995 | 223 |

The counts exclude the execution client's own sockets. The two passes took 27.93 and 29.05 seconds while an unrelated execution replay was running. This comparison measures connection use only. It provides no evidence of a wall-time speedup.

## Development runs with unchanged inputs

Add `--changed` to a local development command to reuse successful suites whose inputs match. Leave it off for CI and release verification. Ordinary runs always execute every selected suite, even if a previous development run passed.

```sh
tools/check-orb.py --changed --build build --only archive_req light_req \
  --cache build/orb-devnet-1 --devnet ../eth-cl-refs/devnet --vectors ../eth-cl-refs/vectors/tests
```

The first run executes both suites. Repeat the command for a warm check. Editing or rebuilding `archive-req-test` reruns `archive_req`. For `range_columns`, adding or removing `--libp2p`, changing the bridge path or rebuilding the selected bridge reruns the test. The summary separates executed suites, cached results and failures. Cached suites produce no new test log.

The driver hashes the effective command, resolved paths, job counts, timeout, Python interpreter, Python drivers and helpers under `tools` and `tests`, the actual executables and the public fixtures for each suite. Suites that invoke eth-cpp also track `ETHCPP_NATIVE_BOGOTA`. Relevant inputs include the execution client, Go peer, KZG setup, blob fixture and network configurations. It checks file bytes and metadata before and after each successful run. Shared inputs are read once per scan. The vector checks cover the specific column, light client, proposer and PTC cases consumed by those suites. The Orb prefix scan uses the capture's configuration, genesis and public block and envelope directories. Keep fixture directories separate from generated logs and build output.

Pass records live under `--logs` in `.orb-passes-v1.json`. A full or interrupted run invalidates previous records for its selection. Failures, timeouts and input changes during testing prevent publication of any selected passes. Use a separate logs directory for independent concurrent development runs. The cache covers the listed local inputs. Changes to the operating system, installed libraries or external services warrant a full run.

Run `python3 -B tests/orb_cache.py` to exercise cache invalidation and failure handling with temporary inputs.

### Measured development runs

One local run used an 11-core Apple M3 Pro, 18 GiB RAM, macOS 27.2.1 arm64, Python 3.9.6 and prebuilt release binaries. This measurement covered the 39 suites available before `column_subset`, `orbit_availability`, `range_columns` and `range_column_selection` were added. The command below uses environment variables for the local `eth-cpp` executable and the public duty snapshot. Run it twice with the same initially empty log directory. The first pass starts with no saved test results. The OS file cache was left alone.

```sh
tools/check-orb.py --build build-duties --logs build-duties/cache-all \
  --cache ../eth-cl-refs/orb-devnet-1 --devnet ../eth-cl-refs/devnet \
  --vectors ../eth-cl-refs/vectors/tests --execution "$ETH_CPP" \
  --libp2p build-duties/libp2p-peer --snapshot "$ORB_SNAPSHOT" \
  --ptc build-ptc/recaptured --next build-ptc/fresh-next --bogota \
  --blob-fixture ../eth-c++/tests/blob.json --columns build/public-columns-orb \
  --deposit build/public-columns-orb --siblings build/peer-siblings \
  --changed -j4 --threads 2
```

| Development check | Executed | Passed in this run | Cached | Failed | Driver time | Wall time including startup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Empty pass cache | 39 | 39 | 0 | 0 | 64.85 s | 64.93 s |
| Immediately repeated | 0 | 0 | 39 | 0 | 0.59 s | 0.636 s |

The warm run re-executed **zero suites**. These numbers measure development feedback only. They do not measure client throughput or replace full verification. In a separate `--only light_req archive_req` run with two concurrent jobs and two threads, both suites passed in 6.54 s. An unchanged repeat reused both in 0.53 s. Touching just `archive-req-test` reran and passed `archive_req`, reused `light_req` and took 4.60 s.

## Resource limits

Use `--jobs N` to bound concurrent suites from 1 to 32. The default is one suite per three reported CPUs, capped at four. `--threads N` controls nested replay workers and validator fixture jobs, from 1 to 32. Its default is the CPU count divided by concurrent suites, rounded down and clamped to 1–6. Individual clients may also use their own internal threads. Use `--jobs 1 --threads 1` for serial diagnosis.

The default `--timeout 900` applies to each suite in seconds. On timeout the driver stops that suite's process group and continues. Exit codes are 0 for all passed, 1 for failures or timeouts, 2 for invalid arguments or setup errors, and 130 for keyboard interruption.
