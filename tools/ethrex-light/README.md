# Ethrex light client comparison

This offline driver runs the [Ethrex light client](https://github.com/lambdaclass/ethrex/tree/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/src/light_client)
on its signed Sepolia Gloas capture. It measures a fresh process including
file input, JSON decoding, bootstrap, committee and head verification,
and output. It does not exercise HTTP, peer discovery, full beacon state
transition, or the Ethrex execution node.

The [build script](build.rs) checks six Git blob IDs before compiling.
It uses the full upstream `types.rs`, `merkle.rs`, `bls.rs` and `sync.rs`
unchanged. Two excerpts provide the upstream `Bytes20` SSZ wrapper and
`light_client_spec_from` configuration parser. The adapter exposes the
same `ethereum_types` re-exports used by `ethrex_common` and the parser's
`Spec` error variant. This keeps the execution and transport dependencies
out of the timed executable. The Rust release profile follows Ethrex.

## Run on a Linux build host

From this repository's root, prepare a disposable build directory.
Set `refs` to the directory containing the pinned Ethrex checkout.
Use the adapter's lockfile, which Cargo resolved from the upstream workspace lockfile.

```sh
refs=$(realpath ../eth-cl-refs)
export ETHREX_SRC="$refs/ethrex"
export RUSTC_WRAPPER=sccache
work=$(mktemp -d)
cp -r tools/ethrex-light/{Cargo.toml,Cargo.lock,build.rs,src} "$work/"
ln -s "$ETHREX_SRC/tooling/partial/testdata" "$work/testdata"
cargo build --release --locked --manifest-path "$work/Cargo.toml"
cargo test --release --locked --manifest-path "$work/Cargo.toml"
sccache gcc -std=c17 -O2 -Wall -Wextra -Werror -c tests/measure_child.c -o "$work/measure_child.o"
gcc "$work/measure_child.o" -o "$work/measure_child"
make -j6 COMPILER_CACHE=sccache build/light build/light-offline-static
light=build/light-offline-static
for cpu in 0 0-7
do
    for rounds in 1 8
    do
        taskset -c "$cpu" python3 -B tests/compare_ethrex_light.py "$light" \
            "$work/target/release/ethrex-light" "$refs" --rounds "$rounds" --pairs 24 \
            --launcher "$work/measure_child" >"$work/$cpu-$rounds.jsonl"
    done
done
python3 -B tests/verify_ethrex_light.py --refs "$refs" --table
```

The static target needs Linux system archives. For the network-capable
command select `light=build/light` in the script. For the optional
[compact build](../../docs/LIGHT-JSON.md), run
`make -j6 COMPILER_CACHE=sccache build/light-compact` and select
`light=build/light-compact`. On Linux with RELR support use
`build/light-packed` for the packed variant. For a direct comparison,
pass the packed executable first, replace the Ethrex executable with
`build/light-compact` and add `--reference-label compact --advance`.
For the later OpenSSL comparison, build `build/light-lazy` and
`build/light-packed` together, pass them in that order and use
`--reference-label packed --advance --rounds 1`. The Ethrex comparisons
use the default reference label.

To reproduce the `size` measurements, use a fresh build directory
so the compiler flags apply to every C++ object.

```sh
make -j6 COMPILER_CACHE=sccache BUILD=slim \
    CXXFLAGS='-Os -g0 -Wall -Wextra -ffunction-sections -fdata-sections' slim/light-lazy
light=slim/light-lazy
```

The `size` control uses [revision f707ebf](https://github.com/alt-research/eth-cl-cpp/commit/f707ebfa1de181db4148f51b85bf33b7043d0ac1).
The `stdio` control uses the new bounded reader and output routines
with the Linux `sched_getaffinity` block in `main` omitted. The
`affinity` build includes that block. Use the same size flags for
each. Run the new executable first with `--advance --rounds 1` and
set `--reference-label size` or `--reference-label stdio` to match
the old executable in each direct pair. Keep both commands on the
same CPU set. The worker cap never changes the process affinity.

For the bootstrap lifetime comparison, build the parent at `4bac435`
and the revised command with those same size flags. Pass the parent
as the second executable with `--advance --rounds 1 --reference-label affinity`.
For the borrowed update comparison use `5be3bf8` as the second
executable with `--advance --rounds 1 --reference-label bootstrap`.

To reproduce the
intermediate offline build that still uses shared libc, use
`make -j6 RECOMPILE=1 COMPILER_CACHE=sccache LDFLAGS='-static-libstdc++ -static-libgcc' build/light-offline`
and select `light=build/light-offline`. The
[published results](../../docs/RESULTS.md#signed-sepolia-updates-against-ethrex)
identify the builds and hosts separately.

The [comparison](../../tests/compare_ethrex_light.py) uses a JSON configuration
and individually wrapped Beacon API responses for both executables. It passes
the current slot directly. The adapter uses Sepolia's genesis time from
`genesis.json`. The first full update in the capture predates the bootstrap
committee. The driver receives the second full update followed by one or
more pairs of optimistic and finality updates. Repeating these pairs
measures verification in a retained store while repeating the same signed
heads. Each client must reject a substituted signature at each of the
three update positions before the comparison can proceed.

For a change in both heads, add `--advance --rounds 1` in place of
`--rounds "$rounds"`. This mode checks and assembles the
[earlier bootstrap proof](../../tests/ethrex_finality.py) once outside
the timing. Both processes start at slot 11,386,944 and must finalize
11,393,472 with the optimistic head at 11,393,552. The other measurements
start at the published finalized header.

The native [launcher](../../tests/measure_child.c) measures elapsed time
from fork to exit, CPU time and peak RSS. A small parent keeps Python's
resident pages out of the child measurement. Each setting has four
warm-up pairs and 24 recorded pairs with alternating launch order. The
[verifier](../../tests/verify_ethrex_light.py) checks the published records,
including their exact digests, inputs, ordered pairs, heads and medians.
New measurements in `$work` will have their own timings and digests.
