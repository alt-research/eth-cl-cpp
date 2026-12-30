# Historical Beacon REST fixtures

[The adapter](../tests/upstream_rest.py) starts `beacon-rest` on a temporary loopback port at [Grandine's mainnet genesis](https://github.com/grandinetech/grandine/blob/22ffb10bd55688f8ccf75dbc4f19779a5bc39504/predefined_chains/assets/mainnet_genesis_state.ssz). The server must verify the Phase 0 state root `0x7e76880eb67bbdc86250aa578958e9d0675e64e714337855204fb5abaaf82c2b` before serving any requests.

```sh
python3 -B tests/upstream_rest.py build/beacon-rest ../eth-cl-refs
```

For a smaller offline fixture directory, copy only the four files in the manifest below. The adapter verifies each SHA-256 before use. The check needs Python 3 and the built server.

```sh
python3 -B tests/upstream_rest.py --list-files > build/upstream-rest-files.txt
rsync -a --files-from=build/upstream-rest-files.txt ../eth-cl-refs/ build/upstream-rest-fixtures/
python3 -B tests/upstream_rest.py build/beacon-rest build/upstream-rest-fixtures
```

## Results

Of 251 requests, 216 match the upstream expectations. These include 98 HTTP 200 responses, 104 HTTP 400 responses and 14 HTTP 404 responses. The test asserts the local outcome of each of the other 35 requests separately. A changed result requires review in either direction.

| Upstream input | Coverage | Requests | Matches |
| --- | --- | ---: | ---: |
| Nimbus 0–54 | Genesis, state roots, forks, finality checkpoints | 55 | 55 |
| Nimbus 55–151 | Validator records, IDs and status filters | 97 | 77 |
| Nimbus 152–187 | Balances and identities | 36 | 27 |
| Nimbus 188–203 | Committees and RANDAO | 16 | 16 |
| Nimbus 247–262 | Block roots | 16 | 16 |
| Nimbus 345–354 | V1 and V2 proposer duties | 10 | 10 |
| Nimbus 374–387 | Attester duties | 14 | 11 |
| Lodestar | Repeated, comma-separated and percent-encoded validator IDs | 7 | 4 |

The [Nimbus rules](https://github.com/status-im/nimbus-eth2/blob/0608140f37b2abf9ac3a3bbc1d5579fc0904e019/ncli/resttest-rules.json) use zero-based indices here. The adapter replays the methods, URLs, JSON bytes and requested headers from 244 of the 442 rules. It implements the selected [Nimbus comparisons](https://github.com/status-im/nimbus-eth2/blob/0608140f37b2abf9ac3a3bbc1d5579fc0904e019/ncli/resttest.nim#L730-L868) for status, headers and JSON structure. Strict comparisons require the exact set of object keys. Each array element must conform to the first template element. The selected JSON operators compare scalar types only.

The [Lodestar cases](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/packages/beacon-node/test/e2e/api/impl/beacon/state/queryArrayCompliance.test.ts) use the [mainnet column count](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/packages/params/src/presets/mainnet.ts#L139) for the test server's upper bound. The adapter constructs the queries directly, including 64 comma-separated IDs and `id=1%2C2`, and checks the resulting records. It uses the genesis registry in place of Lodestar's 512-validator development node.

For an independent value check, the adapter reads all 21,063 validators and balances from the SSZ state, recomputes the genesis block root and uses the [Phase 0 shuffle](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/beacon-chain.md#compute_shuffled_index) to derive all 160 epoch-zero committees, the 32 proposer assignments and validator 0's attester duty. The test checks returned values, dependent roots and finality flags wherever applicable. Coverage is limited to this snapshot and the listed requests. Neither upstream client runtime is launched.

The adapter also requests the full validator records, balances and identities at genesis. It reconstructs all three JSON bodies from the SSZ input and compares the SHA-256 digest of each decoded HTTP body, including row order, field order, integer strings and hexadecimal formatting. These three local regression checks are separate from the upstream request counts.

## Compare registry response times

On Linux, run [the comparison](../tests/compare_registry_rest.py) with two distinct builds and the pinned Grandine SSZ fixture. Use an available CPU set and keep it fixed for both servers and the HTTP client.

```sh
taskset -c 0-7 python3 -B tests/compare_registry_rest.py \
    before/beacon-rest build/beacon-rest ../eth-cl-refs --pairs 8 > build/registry.jsonl
```

Each server handles four warmup requests per route before the timed pairs. Requests alternate which build goes first, using a fresh loopback connection each time. Wall time covers the connection, request and complete HTTP body read. CPU time comes from the server’s process clock across all worker threads. Every response, including warmups, must match the SSZ-derived digest. Digest comparison and server startup fall outside the timed interval.

The final JSON line includes per-route medians and the count of pairs where the second build was faster. The peak RSS for each server covers its full lifetime through the last request, including checkpoint loading and all three routes. These measurements describe one sequential reader at mainnet genesis.

### Compare with Rattle’s offline server

The [Rattle v0.5.3 `folder` example](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05/crates/beacon_api/examples/folder) serves the upstream `beacon_api` crate directly from a directory of snapshots. The comparison supplies only the mainnet configuration and Grandine’s genesis state in a temporary directory. It verifies the head state root and finality flags over loopback before timing. Both servers run without peers, an execution client or validator keys.

For an offline Rust release build, extract the nine local crates required by the example. Restrict workspace membership in the temporary copy so Cargo can resolve the example without fetching unrelated networking dependencies. The upstream server source and release profile stay unchanged.

```sh
refs=../eth-cl-refs
work=$(mktemp -d)
git -C "$refs/rattle" archive 32df904beb911d11afec18de716c78ba67abca05 -- \
    Cargo.toml crates/beacon_api crates/config crates/json crates/types crates/yaml \
    crates/snappy crates/hashes crates/ssz crates/ssz_read | tar -x -C "$work"
sed -i 's@^members = .*@members = ["crates/*"]@' "$work/Cargo.toml"
RUSTC_WRAPPER=sccache cargo build --manifest-path "$work/Cargo.toml" \
    --offline --release -p beacon_api --example folder
taskset -c 0-7 python3 -B tests/compare_registry_rest.py \
    "$work/target/release/examples/folder" build/beacon-rest "$refs" \
    --rattle-folder "$refs/consensus-specs/configs/mainnet.yaml" \
    --pairs 8 > build/registry-rattle.jsonl
```

This mode measures GET `validators`, GET `validator_balances` and POST `validator_identities` with `[]`, all under `/eth/v1/beacon/states/head/`. The first C++ request streams HTTP chunks. These three responses fit the [snapshot budget](REST.md), so both servers send a content length during timing. Outside the timed interval the client decodes every JSON body, rejects duplicate fields and unquoted numbers, and compares each normalized document with all 21,063 expected rows from SSZ. Normalization allows differences in object key order, whitespace and equivalent escape sequences. It preserves array order, scalar types, decimal strings and hexadecimal text. The log records both raw body and normalized SHA-256 digests.

`speedup` divides Rattle’s median time by the C++ median. Rattle’s [example loop](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/beacon_api/examples/folder/src/main.rs) sleeps for 5 ms when idle. Wall time can include that delay. Server CPU excludes time asleep. The comparison covers single-reader HTTP requests on fixed snapshots and says nothing about live node throughput or synchronization.

The [first encoder](results/registry-genesis-before-8cpu-x86_64.jsonl)
reduced median full-record time from 238.244 to 23.232 ms in a C++
comparison, but [lost to Rattle](results/registry-genesis-first-rattle-8cpu-x86_64.jsonl)
on all three median response times. The [cached build](results/registry-genesis-rattle-8cpu-x86_64.jsonl)
and [current build](results/registry-genesis-current-rattle-8cpu-x86_64.jsonl)
both used less server CPU and elapsed time in all 24 pairs per build.
The [table](PERFORMANCE-COVERAGE.md#beacon-rest-at-mainnet-genesis) includes
the memory cost. Registries too large for the cache and requests against a
new snapshot still pay the encoding cost.

Reconstruct the SSZ references and verify the stored samples with

```sh
python3 -B tests/verify_registry_rest.py --refs ../eth-cl-refs
```

## Differences

- For 20 queries with large validator IDs, Nimbus expects 400 or 500. This server accepts unsigned 64-bit IDs, omits unknown validators from lists and returns 404 on a missing individual record.
- Eight Nimbus queries combine a status group with a member, such as `active` and `active_ongoing`. The server applies the union and returns 200. Nimbus expects 400.
- The three unknown indices in Nimbus 382–384 receive 400 for invalid [attester duty indices](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/duties/attester.yaml). Nimbus expects 200, 500 and 500 respectively.
- Nimbus 185 expects exactly two identity fields. The response also includes `activation_epoch`, required in the pinned [validator identity schema](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/types/api.yaml#L29-L40).
- Lodestar accepts 128 repeated IDs for validators and balances and expects 400 for 129 comma-separated IDs. The pinned [validator](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/validators.yaml) and [balance](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/validator_balances.yaml) GET schemas specify 64 IDs and 414 for too many IDs. All three requests receive 414 locally.
