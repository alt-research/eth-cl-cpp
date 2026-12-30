# Fast development checks

Run `tools/dev.py` from a checkout with the build dependencies listed in the README. Python 3.9 or newer is required. For consensus fixtures, set `CL_VECTORS` to the extracted release's `tests` directory. The default is `../eth-cl-refs/vectors/tests`.

```sh
tools/dev.py unit reqresp
tools/dev.py --release enr peer-directory peer-cli -j4
tools/dev.py --release libp2p -j4
tools/dev.py --release ethrex -j4
tools/dev.py --release engine follow-finality rest-preferences rest-operation-pool -j4
tools/dev.py peers
tools/dev.py --release peers --orb-cache ../eth-cl-refs/orb-devnet-1
tools/dev.py signing deposit attestation
tools/dev.py --watch journal
```

The first command for each test family compiles its runner. With `--watch`, the runner executes again after source or build script edits. Use Ctrl+C to stop. The watcher reports failed checks and waits for another edit. It starts no validator or public network client.

Use `tools/dev.py --watch ethrex -j4` while changing the light client. Make builds
`light` once per edit. Four independent checks run against the pinned Ethrex
Sepolia capture, covering saved responses, finality advancement, HTTP polling
and local streams. The runner accepts `--ethrex-refs DIR` for the parent of the
`ethrex` checkout. By default it uses `UPSTREAM_EXTRA_REFS` or `../eth-cl-refs`.
Use `make test-light-json` separately for the consensus JSON vectors.

The `peers` group builds the archive responder and range sync test binaries, then runs both against the saved Fulu and Gloas capture. Override its directory with `--devnet PATH`. Add `--orb-cache PATH` for the [signed Orb prefix](ORBIT.md). These checks exercise [Status negotiation](RANGE-CLI.md#historical-status-exchange), forward and reverse replay, and refusal to publish a failed range. They use local callbacks. The [integration suite](ORB-TESTS.md) also covers sockets, libp2p and a disposable execution client.

The `enr` selector checks signed discovery records and fork metadata.
`peer-directory` checks sequence numbers and fork selection. `peer-cli`
tests [signed identity imports](PEER-DIRECTORY.md) using a loopback API and
temporary caches. These three checks run without external fixtures. The
`discovery` selector adds native discv5 packet, session and message tests.
The optional [`discovery-geth`](DISCOVERY.md#interoperability-tests) selector
uses a pinned go-ethereum checkout and two local UDP fixtures. The
`engine` selector runs the loopback Engine and checkpoint tests with the
saved Fulu and Gloas devnet. `follow-finality` uses the same capture to verify
signed finality across the fork and check publication after proof failures.
Pass `--devnet DIR` to select a capture.
Optional `--execution PATH` runs eth-cpp in a temporary database and
`--mainnet DIR` adds a public slot 15,976,032 capture. The
`rest-preferences` selector uses the Gloas and Heze minimal networking
fixtures under `--vectors DIR`. The `rest-operation-pool` selector uses Fulu
and Izar minimal gossip fixtures from the same directory for proposer and
attester slashings, signed BLS changes and voluntary exits. It also checks
payload attestations, committee aggregates and [sync committee contributions](REST.md#sync-committee-contributions)
on the supported forks. These tests need no live validator.
Combining selectors builds each target once and runs independent Python
checks in parallel up to the selected job count.

The `libp2p` group exercises C++ Noise identity binding and record framing,
Yamux flow control, Mplex fragmentation, resets and malformed inputs.
For [cross-implementation checks](LIBP2P.md#checked-replays), run the
requesters against the Go responder using the pinned Prysm module graph.

## Focus on a failing case

```sh
tools/dev.py
tools/dev.py --release minimal/izar/operations/block_header
tools/dev.py minimal/izar/operations/block_header/pyspec_tests/invalid_parent_root
tools/dev.py --watch minimal/izar/networking/gossip_beacon_block
```

The default selection checks six block header cases, 71 attestations and 41 gossip cases on v1.7.3. Pass multiple fixture directories to run them concurrently. Choose the handler for networking and light-client suites so the command can select the correct binary. A nonexistent directory, failed build, empty selection in a runner or failed test produces a nonzero exit status in single-run mode. The command does not download missing fixtures.

## Builds and caches

`make DEV=1` uses `build-dev`, low optimization, and a precompiled transition header. It extracts the rules from the same include list as the release build. An edit to a single rule compiles just that unit before linking. A shared header edit invalidates all dependent units. Use the normal release build for client performance measurements.

For both release and development builds, Make detects `.deps/sccache/bin/sccache` or a system `sccache`. Ordinary C and C++ compilation uses that cache. The precompiled header and its rule objects compile directly. With no sccache, builds still work. Set `COMPILER_CACHE=` to disable it. Use a fresh build directory after changing compilers or flags.

### Rebuild after transferring source

An archive can restore a changed source file with a timestamp older than
its object. In that case Make can skip the compiler before sccache sees the
change. After copying source into a populated workspace, run the desired
targets once with `RECOMPILE=1`.

```sh
make -j7 RECOMPILE=1 build/beacon-forks build/range-sync test-libp2p test-gossipsub
```

This sends the requested C and C++ compilations back through the configured
launcher and relinks their binaries. It leaves existing fixtures, dependency
checkouts and unrelated targets in place. The development profile regenerates
its precompiled header and rule objects directly. Without a cache the compiler
does the work. Leave `RECOMPILE` unset for normal incremental edits.
Keep `SCCACHE_RECACHE` unset to allow cache hits.

`make -j6 test-changed` reuses successful standalone test results when the executable, driver and Makefile are unchanged. A failed run removes its stamp before the next attempt. The stamp does not cover external environment changes. `make test` always executes all standalone groups. Separate targets include `test-unit`, `test-journal`, `test-attestation`, `test-deposit`, `test-reqresp`, `test-keystore` and `test-xmss`.

### Measured compiler cache reuse

On December 30, 2026 a GCP Linux x86-64 guest ran `make -j6 build/beacon build/light build/unit`
with GCC 13.3 and sccache 0.7.7. The [measurements](results/sccache-gcp-x86_64.json)
include linking. Third-party dependencies were already built. Each of the first
three runs started with an empty build directory at the same path.

| Build | Cache hits | Misses | Wall time |
| --- | ---: | ---: | ---: |
| Force recompilation with `SCCACHE_RECACHE=1` | 0 | 38 | 59.096 s |
| Rebuild from the populated cache | 38 | 0 | 0.492 s |
| Repeat the clean rebuild | 38 | 0 | 0.486 s |
| Replace only `src/light_json.cpp` with the version at `36cdf29` | 0 | 1 | 8.843 s |
| Restore the cached decoder | 1 | 0 | 0.358 s |

The two clean rebuilds were 120× and 122× faster than the forced
recompilation. All three executables had identical SHA-256 digests across
those builds. With the build directory retained, changing the decoder
invalidated only its object and changed only `light`. Restoring it recovered
the original hash. The HTTP tests passed on both decoder versions.

Use normal Make invocations for edits. The forced recache setting above
supplied a baseline for measurement. Test execution, downloading dependencies
and client runtime are outside these timings.

### Rechecking the native GossipSub build

On December 30 two GCP guests used sccache 0.7.7 with `RECOMPILE=1`. The
first run after the Status clock edit had 130 of 137 release hits and
50 of 56 sanitizer hits. The next two runs used the populated caches.
One started in a fresh output directory and the other reused that directory.
Both ran the selected tests. Times include compilation, linking and those
tests. Every object and executable in the final output matched the earlier
build of the same configuration byte for byte.

| Configuration | Fresh output | Reused output | Hits per warm run | Matching executables |
| --- | ---: | ---: | ---: | ---: |
| Release, seven jobs | 9.576 s | 9.239 s | 137/137 | 58 |
| AddressSanitizer and UndefinedBehaviorSanitizer, five jobs | 1.496 s | 1.473 s | 56/56 | 9 |

The release selection included `all test orb-tests test-enr`. The sanitizer
selection built `beacon`, `light`, `range-sync`, `beacon-forks` and ran
`test-libp2p test-gossipsub`. Both used prebuilt dependencies. The separate
consensus vectors, paired execution suites and network replays are outside
these timings.

## Scheduling the full release

`JOBS=7 tools/check-all.sh build ../eth-cl-refs/vectors/tests ../eth-cl-refs/extra build/run-1` runs 121 groups of release tests in one queue. Workers take longer state-transition and fork-choice cases early, without waiting for a previous test category to finish. Use a new output directory for each run. Its `timings.json` records wall time and per-group durations. `JOBS` limits simultaneous processes. Each conformance runner uses one thread.

The runner checks the exact [v1.7.3 case counts](../tools/release-counts.json) per group and requires all four phase summaries before adding the supplemental checks. `python3 -B tests/release_driver.py` exercises missing reports, a nonzero exit, empty output and a case-count change that preserves the grand total. None of these release checks reuse test results.

On the M3 Pro, one seven-worker run took 140.91 s for the release groups versus 170.76 s for the earlier sequential stages with seven workers. All 121 reports matched. Another run with eight workers and exact count checks took 129.48 s. These observations exclude supplemental checks, use locally extracted vectors and can vary with concurrent builds and file caching.

## Measurement

On December 30, 2026 the Linux x86-64 GCP build of `beacon` was repeated in
two empty output directories using six make jobs, the same dependencies
and a warm sccache 0.7.7. An explicit compiler launcher took 0.74 seconds
and automatic discovery took 0.72 seconds. Each build recorded 21 cache
hits and zero additional misses. Both produced the original executable
byte for byte. These are warm rebuilds of unchanged inputs. Compiling
changed code and running the test suites are separate costs.

On an M3 Pro, five alternating pairs forced recompilation of `src/rules_block.inc` with `make -W`, linked the runner and executed the same six Izar header tests. Median wall time was 3.828 seconds in release and 0.415 seconds in development, a 9.23× improvement. [Raw samples](results/dev-loop.jsonl) include both compile and test time. The benchmark uses existing build directories.

```sh
make -sj8 -W src/rules_block.inc build/conformance
build/conformance "$CL_VECTORS" minimal/izar/operations/block_header
make -sj8 DEV=1 -W src/rules_block.inc build-dev/conformance
build-dev/conformance "$CL_VECTORS" minimal/izar/operations/block_header
```

For full validation use the [release and client checks](CONFORMANCE.md). The focused tests do not establish release coverage.
