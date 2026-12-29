# Local Beacon API for a verified checkpoint

`beacon-rest` serves an immutable view of one SSZ checkpoint on IPv4 loopback. It validates the state schema, fork, internal constraints and expected hash tree root before listening. Obtain the root independently from a trusted source. The server has no peer network, execution engine, signing duties or credentials. Other users on the same machine can read the snapshot. Restart the process to change checkpoints.

```sh
make -j6 build/beacon-rest
build/beacon-rest --config config.yaml --state-root "$TRUSTED_ROOT" \
    --block signed-block.ssz --port 5052 state.ssz
```

Omit `--config` for mainnet. Pass `--port 0` to have the OS pick an available port. The program prints the listening URL. Stop it with Ctrl+C. The optional `--block` must be the signed block at the checkpoint's nonzero slot. The server checks the block root, state root and proposer signature. A checkpoint without the block can still serve block roots. Its signed header and block are unavailable.

```sh
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/states/head/root
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/headers/head
curl -fsS -H 'Accept: application/octet-stream' \
    http://127.0.0.1:5052/eth/v2/debug/beacon/states/head -o snapshot.ssz
```

The supported GET and HEAD operations follow the [pinned Beacon APIs](https://github.com/ethereum/beacon-APIs/tree/21bc2c853978ec286b85a98e0eaf07546048d4d5). Requests use one HTTP/1.1 connection per response. The server supports four concurrent requests, a 16 KiB request-header limit and no request bodies. It does not enable CORS.

| Path under `/eth/` | Behavior |
| --- | --- |
| `v1/node/version`, `v1/node/syncing` | Reports local block slot, distance to the wall-clock slot, optimistic status and offline EL. A positive distance sets `is_syncing`. The static checkpoint cannot catch up. |
| `v1/node/health` | Degraded HTTP 206 by default. `syncing_status` accepts a final HTTP response code from 200 to 599. |
| `v1/config/fork_schedule`, `v1/config/deposit_contract`, `v1/beacon/genesis` | Scheduled forks, deposit contract and genesis metadata from the supplied configuration and state. |
| `v1/beacon/states/{state_id}/root`, `.../fork`, `.../finality_checkpoints` | State metadata. Returned finality checkpoints can refer to historical states outside this snapshot. |
| `v1/beacon/states/{state_id}/validators/{id}` | Single validator by index or BLS public key through Heze. Izar uses another key schema and returns 501. |
| `v1/beacon/states/{state_id}/randao` | State's RANDAO mix, optionally for a retained `epoch`. |
| `v1/beacon/blocks/{block_id}/root` | Root of the latest block in the checkpoint, which can precede the state slot after skipped slots. |
| `v1/beacon/headers`, `v1/beacon/headers/{block_id}` | Verified signed header. Query the collection by `slot` and `parent_root`. |
| `v2/beacon/blocks/{block_id}`, `v2/debug/beacon/states/{state_id}` | Binary SSZ with `Eth-Consensus-Version`. Requests requiring JSON receive 406. |

Identifiers accept `head`, the exact slot or the matching 32-byte root. The aliases `genesis`, `finalized` and state-only `justified` resolve only when the snapshot establishes the requested identity. Unavailable objects return 404. Invalid identifiers return 400. The service treats a known execution payload or Gloas or later chain as optimistic. A trusted state root alone does not establish local execution validity or data availability. Izar SSZ and its `pq_signature` header field extend the pinned API, which specifies forks through Heze.

Run `python3 -B tests/rest.py build CAPTURE` with the same Fulu-to-Gloas fixture as `tests/network.py`. The test verifies independently computed block-header roots, signed data, exact SSZ, validator fields, RANDAO, startup rejection of wrong roots or signatures and parallel requests.
