# Check an execution checkpoint before following

Use a trusted post-Merge Beacon state from Bellatrix through Fulu and its independently trusted SSZ state root. The default network is mainnet. Add `--config FILE` for a different network.

```sh
build/beacon engine --state-root "$TRUSTED_STATE_ROOT" \
  --execution-endpoint http://127.0.0.1:8551 \
  --execution-jwt-secret "$JWT_FILE" checkpoint.ssz
```

The command verifies the checkpoint locally before contacting the Engine. It requires the payload import method for the checkpoint fork and checks `eth_chainId` against the configured deposit chain ID. A lookup by execution block hash compares the returned hash, parent, number, timestamp, state root and receipts root with the Beacon state's execution header. A final `eth_getCode` request reads the deposit contract at that same block hash. This catches execution nodes that retain the block but cannot read its state.

Success prints `execution_checkpoint matched` with the chain ID, execution block number, hash, state root, timestamp and payload method. The check sends no payloads or fork-choice updates. Running `beacon engine` without a checkpoint or state root retains the capability listing.

A match establishes that the Engine reports the expected block and can answer one state query. It cannot establish full trie availability, execution validity of subsequent payloads or independent consensus finality. Gloas and later checkpoints need separate handling for their split payloads. The check cannot start execution sync. A missing ancestor requires an execution client with the correct chain and state before execution-checked follow can proceed.

## Offline tests

```sh
python3 -B tests/engine_checkpoint.py build/beacon "$DEVNET" \
  --mainnet "$MAINNET_RUN" --execution "$ETH_CPP"
```

The standard suite replays signed Fulu devnet blocks 1–15 and checks the exact RPC sequence against a loopback mock, including a retained header with a failed state lookup. Optional `--mainnet` reads `anchor.ssz` and `blocks/15976032.ssz` from a public capture. Optional `--execution` starts the supplied eth-cpp executable with a fresh temporary database, a synthetic genesis and the devnet chain ID. It checks a missing public ancestor and a matching synthetic checkpoint, then compares the execution head and sync status. Neither optional fixture demonstrates a full mainnet execution sync.
