# Verify Beacon API light client responses over HTTP or from files

`build/light --beacon-json` reads saved [Beacon API light client responses](https://github.com/ethereum/beacon-APIs/tree/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/light_client) from disk. Start with a trusted beacon block root, the network configuration, the genesis validators root and the current slot from a trusted clock. The bootstrap must prove the current sync committee against that block. The [light client store](../src/light.cpp) checks the update slots, sync committee signatures, committee and finality proofs and execution commitments.

```sh
make -j4 build/light
build/light --beacon-json config.yaml "$GENESIS_VALIDATORS_ROOT" \
  "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT" bootstrap.json \
  updates.json finality_update.json optimistic.json
```

Use only the files relevant to that checkpoint in the order they should be applied. A bootstrap alone is valid. The command rejects a range starting with a period older than the store's current committee. It prints both heads only after all inputs pass.

For a Linux build that retains both network transports and reduces memory
use when verifying files, run `make -j4 build/light-compact` and use
`build/light-compact` with the same arguments. It needs GNU-compatible
linker flags, static libcrypto and C++ runtime archives, and curl headers.
HTTP requires `libcurl.so.4` at runtime. Rebuild after updates to any
statically linked library. The [measurements](RESULTS.md#signed-sepolia-updates-against-ethrex)
cover file verification only.

On Linux with GNU ld support for `-z pack-relative-relocs` and a loader
supporting `DT_RELR`, `make -j4 build/light-packed` links the same objects,
discards unused sections and packs relative relocations. The tested
glibc binary requires `GLIBC_ABI_DT_RELR`. It retains HTTP and native
libp2p. See the [paired memory measurements](PERFORMANCE-COVERAGE.md#light-client-verification).

On the same Linux toolchain, `make -j4 build/light-lazy` uses OpenSSL 3
headers and loads `libcrypto.so.3` at runtime for signed peer records,
Noise and Izar. The loader checks all required symbols on first use and
keeps the handle open for the process lifetime. The HTTP path loads
`libcurl.so.4` as needed. For file verification of the Sepolia Gloas
capture, neither library is required. Check that case and the two
missing-library errors with
`python3 -B tests/ethrex_light.py build/light-lazy ../eth-cl-refs --without-transports`.
The normal `build/light` target is unchanged.

The optional `build/light-grouped` target links the same objects as
`build/light-lazy` with the file verifier first. It has the same loader
requirements. To reproduce the [Linux size comparisons](PERFORMANCE-COVERAGE.md#light-client-link-order)
with GCC, use separate build directories for each set of flags.

```sh
make -j4 BUILD=slim CXXFLAGS='-Os -g0 -Wall -Wextra -ffunction-sections -fdata-sections' \
  slim/light-lazy slim/light-grouped
make -j4 BUILD=slim-lto CXXFLAGS='-Os -flto=4 -g0 -Wall -Wextra -ffunction-sections -fdata-sections' \
  LDFLAGS='-Os -flto=4 -Wl,--gc-sections,-z,pack-relative-relocs' slim-lto/light-grouped
```

## Accepted files

- The bootstrap is one object with `version` and `data`. Each update file can contain a single versioned full, finality or optimistic update. The two shorter formats are expanded with the [fork's SSZ defaults](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/altair/light-client/sync-protocol.md#process_light_client_finality_update).
- An updates-by-range file holds an array of 1–128 versioned full updates in consecutive sync committee periods. Each element has its own version. The CLI checks it against the attested header's slot. The signature domain depends on the signature slot.
- The supported versions are Altair through Heze. Izar removes sync committees. The [decoder](../src/light_json.cpp) uses each container's SSZ fields and limits. It expects decimal strings for integers and `0x`-prefixed bytes. Missing, unknown and duplicate fields fail. Each file is limited to 16 MiB.
- The original [SSZ command](../README.md#verify-light-client-updates) still accepts fork-prefixed bootstrap and full update paths. The two file modes work offline. The light store is in memory for a single invocation.

For Capella through Fulu, `execution_root` denotes the committed execution payload header root. From Gloas, `execution_hash` is the block hash proven under the bid in the beacon body. An optimistic head can be newer than the finalized head. Use a finalized state root when checking a finalized checkpoint.

## Sync from a Beacon API

A single invocation fetches and checks the requested responses in order. Use a known beacon block root and a network schedule obtained independently of the server. Select JSON with `--source` or binary SSZ with `--ssz-source`.

```sh
build/light --source "$BEACON" config.yaml "$GENESIS_VALIDATORS_ROOT" \
  "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT"
build/light --ssz-source "$BEACON" config.yaml "$GENESIS_VALIDATORS_ROOT" \
  "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT" bootstrap
```

The first command requests the bootstrap by block root. It then requests every sync committee period from the bootstrap through the supplied current slot, followed by the latest finality and optimistic updates. Each page contains up to 128 updates. A short consecutive prefix advances the next request by the number actually returned. An empty page, gap, unknown signing committee or invalid proof stops the run. A stale update also stops the run. No timeout forces a change to finality.

The second command checks just the bootstrap. To select updates manually, replace `bootstrap` with one or more space-separated actions. The program still fetches the bootstrap first.

| Action | Request |
| --- | --- |
| `updates:START_PERIOD:COUNT` | Exactly `COUNT` consecutive full updates starting at `START_PERIOD`. Use 1–128. |
| `finality` | One finality update |
| `optimistic` | One optimistic update |

The [HTTP reader](../src/light_sync.cpp) reuses its connection where possible and sends GET requests only. It requires HTTP 200, the selected content type and a nonempty response. Each light client body is limited to 16 MiB. Redirects stop the run. Single SSZ responses require `Eth-Consensus-Version`. The [range decoder](../src/light_binary.cpp) checks each eight-byte little-endian length and the four-byte fork digest included in that length. It recomputes the digest at the attested slot, including blob parameter changes. A JSON version and any supplied version header must agree. Neither transport prints a partial result on failure.

## Follow light heads

```sh
build/light --ssz-source "$BEACON" --polls 8 config.yaml \
  "$GENESIS_VALIDATORS_ROOT" "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT"
```

Use `--polls N` with either HTTP mode for 1 to 1,000,000 automatic rounds. Omit explicit actions. The first round starts immediately. Later rounds use the configured slot duration measured from startup on a monotonic clock. A slow response can cross a slot boundary. The verifier updates its local slot before checking each reply and skips missed ticks. Supply a fresh, trusted starting slot. The server cannot move this clock.

Each invocation bootstraps once and keeps the verified store in memory. When catching up, the client requests the committee proofs needed to reach the current period. It can use an already authenticated next committee across the boundary. Once finality crosses into the new period, the next round checks whether another committee is needed.

Both head responses must verify before the program prints the first pair or a changed pair. It still checks signatures on repeated responses. A missing page, stale response, transport error or invalid proof stops the invocation. Earlier complete pairs remain visible. With `--out`, the client downloads and verifies just the final round's finalized state before creating the file. The store does not persist across invocations.

The session follows the [Ethrex partial node's light client](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/src/light_client/mod.rs) in retaining verified committees. The [public mainnet results and request counts](RESULTS.md#reusing-the-light-store) cover two live sessions and the pinned Sepolia capture. Izar has no sync committee, so this mode does not track Orb.

## Save a verified checkpoint

Pass `--out` after the source URL to create an uncompressed beacon state. The destination must be new. Either transport can fetch the light client responses. The state download always uses SSZ.

```sh
build/light --ssz-source "$BEACON" --out checkpoint.ssz config.yaml \
  "$GENESIS_VALIDATORS_ROOT" "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT"
build/beacon state --config config.yaml --state-root "$FINALIZED_STATE_ROOT" checkpoint.ssz
```

For the second command, set `FINALIZED_STATE_ROOT` from the `finalized` line of the first command. The client requests the post-block state by its exact state root from the [debug state endpoint](https://github.com/ethereum/beacon-APIs/tree/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/debug). It checks the version, slot, network genesis validators root, full SSZ hash tree root and latest beacon header. Only then does it publish the bytes and print both heads. A response larger than 512 MiB or a state download taking over 180 seconds fails.

The source must retain that state. A newer optimistic update never determines the output file. With `bootstrap` alone, the file corresponds to the supplied trust anchor and carries no additional finality evidence. The light client does not establish execution validity, data availability or freshness of that anchor.

## HTTP interoperability checks

```sh
make -j4 test-light-checkpoint test-light-http
python3 -B tests/rest.py build ../eth-cl-refs/devnet \
  --refs ../eth-cl-refs --replay-fork --light build/light --light-checkpoint
```

The [Ethrex loopback test](../tests/ethrex_http.py) serves the same pinned Sepolia Gloas responses as JSON and as SSZ encoded independently in Python. Ten sequences succeeded and 61 were rejected. The automatic mode used one connection for four requests and matched the saved JSON heads in both encodings. Failure cases include incomplete pagination, fork and media type mismatches, damaged SSZ frames and bad signatures. The fixture's reduced network configuration determines the test digest. The [transport comparison](RESULTS.md#light-client-http-timing) reports response sizes and timings for the same signed updates.

The [C++ server integration](../tests/rest.py) compares live results with the signed archive and SSZ files. It checks six upstream Altair through Fulu archives and the Fulu to Gloas transition. The upstream first period lacks enough participation to learn the next committee, so each period uses its own trusted checkpoint. These are loopback tests. They do not measure public network latency or independently establish a recent checkpoint.

The [checkpoint tests](../tests/light_checkpoint.py) exercise both encodings on each of eight forks and reopen the verified bytes using `beacon state`. The cross-fork test starts with a Fulu genesis root, checks Gloas finality at slot 16 and an optimistic head at slot 38, then replays the saved slot-16 state through slot 39. Automatic sync, explicit requests and two-round polling all reproduced the independently replayed slot-16 state. Both polling modes emitted a single head pair. Replay from each polled checkpoint matched the original slot-39 state byte for byte.

## Test coverage

For saved files, `build/light-offline` runs the same SSZ and JSON decoders
and light store without the network transports. Hosts with static Linux
system libraries can also build `build/light-offline-static`. Both accept
the same file arguments as `light`, including `--beacon-json`. Neither
binary can fetch data or run a polling session. See the
[paired Ethrex verification results](RESULTS.md#signed-sepolia-updates-against-ethrex).

```sh
make -j4 test-light-offline UPSTREAM_EXTRA_REFS=../eth-cl-refs
make -j4 test-light-offline-static UPSTREAM_EXTRA_REFS=../eth-cl-refs
make -j4 test-light-json \
  LIGHT_JSON_VECTORS=../eth-cl-refs/vectors/tests \
  UPSTREAM_EXTRA_REFS=../eth-cl-refs
```

The [wire test](../tests/light_json.cpp) converts the pinned v1.7.3 YAML values to JSON strings and compares the decoded objects with the official SSZ bytes. All 4,096 cases passed across eight forks, two presets and four response types. These cases reuse the static vectors counted in [conformance](CONFORMANCE.md). Randomized structures only test decoding. Additional checks exercise a 128-item mixed-fork array, branch lengths, integer overflow, malformed objects and input limits.

The [Sepolia test](../tests/ethrex_light.py) checks the digests of seven [Ethrex fixtures](https://github.com/lambdaclass/ethrex/tree/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/testdata/sepolia). It exercises the C++ CLI against the [upstream sync scenarios](https://github.com/lambdaclass/ethrex/blob/bf2962772cfb218d11bd0379dc0b3415a99244d0/tooling/partial/src/light_client/sync.rs) and additional malformed inputs. Seven runs succeeded and 36 were rejected as expected. The store learned the next committee despite the update predating the bootstrap. The finality update advanced the optimistic head and the older optimistic update left it unchanged.

| Head | Sepolia slot | Beacon block root |
| --- | ---: | --- |
| Finalized | 11,393,472 | `0xa8d991bb5d16328401a8b10568b85dcb60bddf62053547069929bab00346a8a7` |
| Optimistic | 11,393,552 | `0xcf9e14fbb1e4128916beb33dfa6aa55c9fb86a5fd92e5ab424fe81223d2deb83` |

The [finality regression](../tests/ethrex_finality.py) uses the same seven files. It verifies an earlier signed update against the supplied bootstrap, then starts a fresh store that explicitly trusts the attested block at slot 11,386,944. The test derives its current committee branch from the captured witnesses and checks the proof against the attested state root. This earlier block has no independent finality proof in the capture.

The C++ verifier advances finality to slot 11,393,472 and its optimistic head to 11,393,552. Eight valid sequences and twelve rejection cases run in each of JSON, raw SSZ and Snappy SSZ. All 24 valid runs returned the expected heads. The 36 invalid runs returned the expected errors without publishing heads.

These trusted roots are test inputs. They cannot establish trust in a current Sepolia head. The offline tests exercise the C++ verifier against captured responses without running an Ethrex node.
