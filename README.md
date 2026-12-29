# eth-cl-cpp

A C++20 Ethereum consensus client for replaying signed beacon blocks and following one chain from a trusted checkpoint. The current release is experimental. Use it for testing and independent state comparisons. Keep validator keys and production duties on a mature client. See [measured results and limitations](docs/RESULTS.md).

The implementation covers Phase 0 through Izar for the selected [consensus-specs v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3) fixtures. It uses blst, hashtree, OpenSSL SHAKE256 and the C Keccak library from ethash. No Rust or Rattle toolchain is required.

## Build

Use a 64-bit little-endian machine, GCC 13 or Apple Clang with C++20, GNU Make, Git, curl, shasum, libcurl headers and OpenSSL 3. The first build fetches pinned versions of blst, hashtree, ethash and the nlohmann JSON header into `.deps`.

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

Use `--payload-dir envelopes` with `blocks` to check signed envelopes from Gloas onward named by unpadded decimal slot, such as `envelopes/16.ssz`. The follower requests envelopes by block root. It requires one for a full parent payload and the terminal block from Gloas onward. A terminal empty payload can therefore stall following.

The node independently derives the execution block hash for included payloads and checked envelopes. This covers the transactions and withdrawals tries, EIP-7685 requests and the fork-specific RLP header. Execution validity and state changes still require an execution client.

Add `--execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret /path/to/jwt.hex` to submit payloads to an execution client. The client exchanges capabilities at startup and requires the appropriate `engine_newPayload` version for each payload. Only `VALID` with the expected block hash is accepted. Use `build/beacon engine` with the same two flags to check authentication and list methods without submitting a payload. Without this option the summary reports `engine unchecked`. The replay benchmark uses this consensus-only mode. No execution fork-choice updates are sent.

This version has no peer discovery, gossip, multi-branch fork choice, blob or data-column availability verification, validator duties or slashing protection. The local API tests use loopback servers. Production interoperability and resource limits under hostile network traffic remain unverified.

## Replay Orbit with eth-cpp

The [orb-devnet-1 test](docs/ORBIT.md) compares signed beacon blocks and their envelopes with independently executed blocks. Build [eth-cpp](https://github.com/jiayaoqijia/eth-cpp/tree/330108f8ceb96b09094b6ac0c923bea8e18b43d9) in the sibling checkout first. Python 3.9 or later and curl are required.

```sh
python3 tests/orbit.py build/beacon ../eth-c++ --jobs 6
python3 tests/orbit.py build/beacon ../eth-c++ --jobs 6 --offline
python3 tests/engine_peer.py build/beacon ../eth-c++
```

The first two commands use the execution client's isolated `orbit` command. Its normal Engine server rejects Bogota at genesis. The third command tests JWT authentication separately on the execution client's local development chain.

Use `--trace-payloads` with `blocks` or `follow` to print one line per locally checked payload. The fields after `payload` are beacon slot, execution height, block hash, parent hash, execution state root, transaction count and gas used. A complete replay also needs a successful exit status.

## Verify light-client updates

```sh
build/light config.yaml "$GENESIS_VALIDATORS_ROOT" "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT" \
  fulu:bootstrap.ssz fulu:update-1.ssz fulu:update-2.ssz
```

Izar removes sync committees. This program rejects Izar bootstraps and updates. Supply the wire fork of each SSZ `LightClientBootstrap` or full `LightClientUpdate` and a current slot from a trusted clock. The program checks the bootstrap against the trusted block root, verifies committee proofs and signatures, and prints separate finalized and optimistic heads. When a checkpoint corresponds to that finalized block, its printed state root can be used with `beacon --state-root`. The light client does not switch to forced finalization on timeout. Its inputs and trust anchor are independent of `beacon follow`.

## Replay a saved Rattle branch

```sh
python3 tools/export-store.py "$STORE"/states/"$START".state "$STORE"/blocks/"$END".block replay
build/beacon blocks --config config.yaml --payload-dir replay/envelopes \
  --out result.ssz replay/start.ssz replay/blocks/*.ssz
```

Set `START` and `END` to the zero-padded slot and block root used as the file stem. The exporter validates v1 record checksums and walks parent links from the chosen block to the anchor. It reads loose records only. For the public Hegota devnet 0 capture, add `--hegota-devnet-0` to the beacon command. This option requires that network's Heze version and epoch. It selects the older v1.7.0-beta.6 registration lengths and exit rules.

## Reproduce the checks

```sh
tools/vectors.sh ../vectors
JOBS=8 tools/run-suites.sh build/conformance ../vectors/tests build/results
build/conformance ../vectors/tests minimal/gloas/operations
```

Choose a new results directory per run. Each invocation reports successes and failures. The runner rejects zero matching tests. It recognizes fixture-specific signature overrides and mock execution results. The beacon executable always requires the signatures specified by the active fork.

The macOS ARM64 and Linux x86-64 runs each passed 79,589 cases. They include 79,445 across both presets in `ssz_static`, `epoch_processing`, `sanity`, `random`, `finality`, `operations`, `fork`, `transition`, `rewards`, `shuffling` and `genesis`. The other 144 cover Merkle branches, light-client sync and update ranking. Fork choice, fast confirmation, optimistic sync, networking, light-client data collection and general vectors are outside this run. Use `make -j4 sanitize` for a separate AddressSanitizer and UndefinedBehaviorSanitizer build and standalone test run.

See [design and references](docs/DESIGN.md) for the implementation and test strategy. [NOTICE](NOTICE) describes the port from eth-cl-rattle. The source is licensed under [GPL-3.0-only](LICENSE).
