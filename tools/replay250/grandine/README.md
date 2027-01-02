# Grandine signed mainnet replay

The adapter calls Grandine's [untrusted state transition](https://github.com/grandinetech/grandine/blob/22ffb10bd55688f8ccf75dbc4f19779a5bc39504/transition_functions/src/combined.rs#L57-L74)
once per signed block. Grandine processes skipped slots, checks signatures
and verifies each resulting state root. Its null execution engine leaves
payload execution outside this consensus replay. The command reads a
mainnet SSZ pre-state and writes a single SSZ post-state after the last
successful transition. It uses an initially empty in-memory public key cache.

Build on a Linux benchmark machine with Rust 1.98.0, Clang and libclang.
Run these commands from the C++ checkout. Keep the staging directory
outside both source trees. The build takes the two database crates from
the same reth revision pinned by Grandine, with the rest of the resolved
dependencies inherited from Grandine's lockfile.

```sh
set -eu
work=$(mktemp -d)
cp -R tools/replay250/grandine "$work/replay"
cd "$work"
mkdir upstream reth
curl -fsSL https://codeload.github.com/grandinetech/grandine/tar.gz/22ffb10bd55688f8ccf75dbc4f19779a5bc39504 -o grandine.tar.gz
curl -fsSL https://codeload.github.com/paradigmxyz/reth/tar.gz/d6324d63e27ef6b7c49cdc9b1977c1b808234c7b -o reth.tar.gz
tar -xzf grandine.tar.gz --strip-components=1 -C upstream
tar -xzf reth.tar.gz --strip-components=1 -C reth
sed -i "s@^libmdbx = .*@libmdbx = { path = '../reth/crates/storage/libmdbx-rs', package = 'reth-libmdbx' }@" upstream/Cargo.toml
cp upstream/Cargo.lock replay/
cd replay
RUSTUP_TOOLCHAIN=1.98.0 cargo build --release
RAYON_NUM_THREADS=8 taskset -c 0-7 target/release/grandine-replay "$PRE" "$OUT" "$BLOCKS"/*.ssz
```

Use a directory of zero-padded, slot-ordered SSZ block files. Compare
the output bytes with the independently verified target. Run the
substituted proposer signature control separately with a fresh output path.
