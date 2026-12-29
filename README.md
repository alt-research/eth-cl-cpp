# eth-cl-cpp

A C++20 Ethereum consensus client for replaying signed beacon blocks and following one chain from a trusted checkpoint. The current release is experimental. Use it for testing and independent state comparisons. Keep validator keys and production duties on a mature client.

The implementation covers Phase 0 through Heze for the selected [consensus-specs v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3) fixtures. It runs natively with blst and hashtree. No Rust or Rattle toolchain is required.

## Build

Use a 64-bit little-endian machine, GCC 13 or Apple Clang with C++20, GNU Make, Git, curl, shasum, libcurl headers and OpenSSL 3. The first build fetches pinned versions of blst, hashtree and the nlohmann JSON header into `.deps`.

```sh
# Ubuntu
sudo apt-get install build-essential git curl libcurl4-openssl-dev libssl-dev libdigest-sha-perl
# macOS with Xcode Command Line Tools
brew install openssl@3
```

```sh
make -j6
make test
build/beacon --help
```

## Run

Start with a trusted SSZ state and a network config from an independent source. The default preset and fork schedule are for mainnet. Use a matching flat Ethereum `config.yaml` on other networks. Inputs ending in `.ssz_snappy` use raw Snappy. Saved states are uncompressed SSZ.

```sh
build/beacon state --config config.yaml start.ssz
build/beacon blocks --config config.yaml --threads 12 --quiet \
  --state-root "$TRUSTED_STATE_ROOT" --out after.ssz start.ssz blocks/*.ssz
build/beacon slots --config config.yaml --out skipped.ssz start.ssz "$TARGET_SLOT"
build/beacon follow --config config.yaml --source http://127.0.0.1:5052 \
  --state-root "$TRUSTED_STATE_ROOT" --out latest.ssz start.ssz --watch
```

- `state` computes the state and latest block roots. A trusted **state** root differs from a trusted **block** root.
- `blocks` consumes files in argument order. Use zero-padded slot names for glob expansion. Empty slots advance automatically. A gap above 8,192 slots requires an explicit `--max-gap`.
- `slots` assumes every intervening slot is empty. This is a state-transition tool.
- `follow` fetches the source's finalized header and signed blocks over the Beacon REST API. Without `--watch` it stops at that header. It checks parent links, signatures and post-state roots, then writes a temporary file and renames it over the checkpoint. Restart from the last saved state after a failure.

### Trust and execution

The checkpoint and network config are trusted local inputs. The operator chooses the chain source. The source supplies the canonical branch and the assertion that its target is finalized. A correct state transition alone cannot establish either of those facts. A checkpoint can have a finalized epoch behind the source target.

Use `--payload-dir envelopes` with `blocks` to check signed Gloas envelopes named by unpadded decimal slot, such as `envelopes/16.ssz`. The follower requests envelopes by block root. It requires one for a full parent payload and the terminal Gloas block. A terminal empty payload can therefore stall following.

Add `--execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret /path/to/jwt.hex` to submit payloads to an execution client. Only `VALID` with the expected block hash is accepted. Without this option the summary reports `engine unchecked`. The replay benchmark uses this consensus-only mode. No execution fork-choice updates are sent.

This version has no peer discovery, gossip, multi-branch fork choice, blob or data-column availability verification, validator duties or slashing protection. It does not implement Izar. The local API tests use loopback servers. Production interoperability and resource limits under hostile network traffic remain unverified.

## Reproduce the checks

```sh
tools/vectors.sh ../vectors
JOBS=8 tools/run-suites.sh build/conformance ../vectors/tests build/results
build/conformance ../vectors/tests minimal/gloas/operations
```

Choose a new results directory per run. Each invocation reports successes and failures. The runner rejects zero matching tests. It recognizes fixture-specific BLS overrides and mock execution results. The beacon executable always requires BLS validation.

The initial run passed 71,003 cases across both presets in `ssz_static`, `epoch_processing`, `sanity`, `random`, `finality`, `operations`, `fork`, `transition`, `rewards`, `shuffling` and `genesis`. These are selected suites. Passing them gives no coverage claim for excluded suites or later spec changes.

See [design and references](docs/DESIGN.md) for the implementation and test strategy. [NOTICE](NOTICE) describes the port from eth-cl-rattle. The source is licensed under [GPL-3.0-only](LICENSE).
