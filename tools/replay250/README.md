# Replaying the 250-block mainnet capture

These are thin command-line adapters to the upstream state transition functions.
Use a Linux x86-64 benchmark guest. See the [comparison](../../docs/REPLAY-250.md)
for the measurement boundary. To inspect existing samples, Python 3.11 or
newer suffices. From the root of this checkout run
`python3 -B tools/replay250/summary.py`. No client binary is needed for that step.

## Inputs

Use archival mainnet data. Obtain the uncompressed SSZ state after slot
16,001,920, the signed blocks in the [manifest](../../docs/results/mainnet-16002171.sha256)
and the state after slot 16,002,171. For archive providers serving the Beacon
API, request `application/octet-stream` from `/eth/v2/debug/beacon/states/{slot}`
and `/eth/v2/beacon/blocks/{slot}`. Name the block files exactly as listed.
Set `PRE`, `BLOCKS`, `EXPECTED` and `CONFIG` to the absolute paths for
these states, the block directory and the mainnet config as shown below.
Use empty scratch space in tmpfs for post-states. Do not run the adapters
against validator data or live databases.

```bash
set -euo pipefail
manifest="$PWD/docs/results/mainnet-16002171.sha256"
(cd "$BLOCKS" && sha256sum *.ssz) | cmp - "$manifest"
sha256sum -c - <<DIGESTS
1baa286c0814dc499db89013311ee46e8484f525bd36f53a085bcee440264ce5  $PRE
8e23715f4041a7ac5c673b57e1f001cbee1f2403bc9fb9f36471f9a597d57306  $EXPECTED
018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5  $CONFIG
DIGESTS
export TMPDIR=/dev/shm
for ref in rattle prysm; do
    runs=4
    binary="$RATTLE"
    if [[ "$ref" == prysm ]]; then
        runs=2
        binary="$PRYSM_REPLAY"
    fi
    nice -n 10 taskset -c 0-7 python3 -Bu tools/compare.py "$CPP" "$binary" \
        "$CONFIG" "$PRE" "$BLOCKS"/*.ssz --reference-label "$ref" --threads 8 \
        --runs "$runs" --metrics --signature-control --expected "$EXPECTED"
done
export RAYON_NUM_THREADS=8
replay() {
    local cpus=$1 name=$2
    shift 2
    nice -n 10 taskset -c "$cpus" python3 -Bu tools/replay250/measure.py \
        "$name" "$PRE" "$BLOCKS" "$manifest" "$@"
}
replay 0-7 lodestar "$NODE" "$LODESTAR_MJS"
replay 0-7 ethlambda "$ETHLAMBDA"
replay 0-7 nimbus "$NIMBUS"
GOMAXPROCS=8 replay 0-7 caplin "$CAPLIN"
replay 8-15 grandine "$GRANDINE"
unset LH_CACHE_KEYS
replay 8-15 lighthouse "$LIGHTHOUSE"
LH_CACHE_KEYS=1 replay 0-7 lighthouse_cached "$LIGHTHOUSE"
JAVA_HOME="$JDK" JAVA_OPTS="-Xmx16g -XX:ActiveProcessorCount=8" replay 8-15 teku "$TEKU"
BLOOD_THREADS=8 replay 0-7 blood "$BLOOD" "$CONFIG"
```

Supply absolute binary paths. The timed clients run as direct processes.
The preflight rejects a different block list and substitutes the second
block's proposer signature into the first block. The measured run uses only
unaltered files. Redirect each command's stdout to its own JSONL file.

## Client versions and builds

* C++ used the bulk attestation key build from the work leading to
  [a34cefa](https://github.com/alt-research/eth-cl-cpp/commit/a34cefa67686c7f85482a8be29d1e1a757fcadd8).
  The benchmark binary SHA-256 begins `17d14fab6357`. The paired logs
  identify the exact C++, eth-cl-rattle v0.5.1 and Prysm binaries.
  Build the [Prysm adapter](../../docs/RESULTS.md#prysm-on-two-signed-mainnet-epochs)
  with Go 1.26.10 from `24cc458b58fcd0a5c054d9f7f0313974d06ec1f4`.
* Lodestar used Node 24.12.0. Put [lodestar.mjs](lodestar.mjs) in an empty
  npm project and use the exact 2.1.1 package versions listed in the file.
  The adapter selects native state transition and enables all three validation flags.
* [EthLambda](ethlambda.rs) v2.0.1 used Rust 1.98.0. Follow the file's
  build instructions in a checkout at `675e530d907332656439e066d0be5d4fefc1a408`.
* [Nimbus](nimbus_replay.nim) v26.12.1 used `0608140f37b2abf9ac3a3bbc1d5579fc0904e019`
  with submodules, Nim 2.4.4 and the normal mainnet preset. Put the file
  under `ncli/`, run `make nimbus-build-system-paths`, then
  `NIMBUS_BUILD_SYSTEM=yes nim c --parallelBuild:5 -d:release -d:disableLTO ncli/nimbus_replay.nim`.
* [Grandine](grandine/README.md) used Rust 1.98.0 and
  `22ffb10bd55688f8ccf75dbc4f19779a5bc39504`.
* [Caplin](caplin/main.go) used Go 1.27.4. From the Erigon module root at
  `017fe428379f516820e72f8b92bd13dee4929737`, run
  `GOWORK=off go build -mod=readonly -trimpath -o caplin /absolute/path/to/caplin/main.go`.
* Teku used `consensys/teku:26.12.1` image ID
  `sha256:b93bd5ec93fe5726034fd76b81838a77ddd19b6cbe94e948b395fa8633c44673`.
  Extract `/opt/teku` and `/opt/java/openjdk` from that image. Use the
  extracted `bin/teku` launcher and its bundled JDK to measure the JVM directly.
* eth-cl-blood v0.1.0 used its distributed Linux `beacon apply` command.
  It reports validated slots without writing an SSZ state.
* Lighthouse used Rust 1.98.0 at `b31bb4ede94963a33392ab1925f530650dd70ea0`.
  Put [lighthouse.rs](lighthouse.rs) in `consensus/state_processing/`
  and append the following to that package's Cargo.toml.

```toml
[[bin]]
name = "lighthouse-replay"
path = "lighthouse.rs"
```

Build with `cargo +1.98.0 build --release -p state_processing --bin lighthouse-replay`.
The measured build used a reduced workspace containing the consensus library,
crypto and required common crates. It kept the upstream SSZ and tree-hash
patches and excluded unrelated dev dependencies, benches and the warp patch.
The initial bulk-only build predates the cache option. Without the option
the adapter follows the same bulk verification path. With it, the adapter
uses the [lcli verification sequence](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/lcli/src/transition_blocks.rs)
with an in-memory vector of decompressed public keys. The adapter invokes
`verify_entire_block` before processing, then suppresses duplicate verification.
The key vector is built from the pre-state inside the timed process.
