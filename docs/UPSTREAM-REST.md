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

## Differences

- For 20 queries with large validator IDs, Nimbus expects 400 or 500. This server accepts unsigned 64-bit IDs, omits unknown validators from lists and returns 404 on a missing individual record.
- Eight Nimbus queries combine a status group with a member, such as `active` and `active_ongoing`. The server applies the union and returns 200. Nimbus expects 400.
- The three unknown indices in Nimbus 382–384 receive 400 for invalid [attester duty indices](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/duties/attester.yaml). Nimbus expects 200, 500 and 500 respectively.
- Nimbus 185 expects exactly two identity fields. The response also includes `activation_epoch`, required in the pinned [validator identity schema](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/types/api.yaml#L29-L40).
- Lodestar accepts 128 repeated IDs for validators and balances and expects 400 for 129 comma-separated IDs. The pinned [validator](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/validators.yaml) and [balance](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/validator_balances.yaml) GET schemas specify 64 IDs and 414 for too many IDs. All three requests receive 414 locally.
