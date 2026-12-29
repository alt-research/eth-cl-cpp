# Verify Beacon API light client responses

`build/light --beacon-json` reads saved [Beacon API light client responses](https://github.com/ethereum/beacon-APIs/tree/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/light_client) from disk. Start with a trusted beacon block root, the network configuration, the genesis validators root and the current slot from a trusted clock. The bootstrap must prove the current sync committee against that block. The [light client store](../src/light.cpp) checks the update slots, sync committee signatures, committee and finality proofs and execution commitments.

```sh
make -j4 build/light
build/light --beacon-json config.yaml "$GENESIS_VALIDATORS_ROOT" \
  "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT" bootstrap.json \
  updates.json finality_update.json optimistic.json
```

Use only the files relevant to that checkpoint in the order they should be applied. A bootstrap alone is valid. The command rejects a range starting with a period older than the store's current committee. It prints both heads only after all inputs pass.

## Accepted files

- The bootstrap is one object with `version` and `data`. Each update file can contain a single versioned full, finality or optimistic update. The two shorter formats are expanded with the [fork's SSZ defaults](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/altair/light-client/sync-protocol.md#process_light_client_finality_update).
- An updates-by-range file holds an array of 1–128 versioned full updates in consecutive sync committee periods. Each element has its own version. The CLI checks it against the attested header's slot. The signature domain depends on the signature slot.
- The supported versions are Altair through Heze. Izar removes sync committees. The [decoder](../src/light_json.cpp) uses each container's SSZ fields and limits. It expects decimal strings for integers and `0x`-prefixed bytes. Missing, unknown and duplicate fields fail. Each file is limited to 16 MiB.
- The original [SSZ command](../README.md#verify-light-client-updates) still accepts fork-prefixed bootstrap and full update paths. Neither command downloads data, advances the full node or persists the light store.

For Capella through Fulu, `execution_root` denotes the committed execution payload header root. From Gloas, `execution_hash` is the block hash proven under the bid in the beacon body. An optimistic head can be newer than the finalized head. Use a finalized state root when checking a finalized checkpoint.

## Test coverage

```sh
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

The fixture's trusted root is a test input. It cannot establish trust in a current Sepolia head. These offline comparisons ran the C++ verifier against captured responses. They did not run the Ethrex node.
