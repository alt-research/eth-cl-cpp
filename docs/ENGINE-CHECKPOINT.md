# Check an execution checkpoint before following

Use a trusted post-Merge Beacon state from Bellatrix through Fulu and its independently trusted SSZ state root. The default network is mainnet. Add `--config FILE` for a different network.

```sh
build/beacon engine --state-root "$TRUSTED_STATE_ROOT" \
  --execution-endpoint http://127.0.0.1:8551 \
  --execution-jwt-secret "$JWT_FILE" checkpoint.ssz
```

The command verifies the checkpoint locally before contacting the Engine. It requires the payload import method for the checkpoint fork and checks `eth_chainId` against the configured deposit chain ID. A lookup by execution block hash compares the returned hash, parent, number, timestamp, state root and receipts root with the Beacon state's execution header.

The Engine can retain both a block and its state after choosing a different branch. The preflight checks `eth_getBlockByNumber` at the checkpoint's exact height. It reports a missing canonical height separately from a different canonical hash. The final `eth_getCode` request reads the deposit contract using the [EIP-1898](https://eips.ethereum.org/EIPS/eip-1898) selector `{"blockHash": "0x…", "requireCanonical": true}`. This guards against a reorganization between the two reads. An error stops the check, including when the Engine has pruned the state or does not support the selector. For side-branch diagnostics, a separate lookup by hash can still inspect a retained block.

Success prints `execution_checkpoint matched` with the chain ID, execution block number, hash, state root, timestamp and payload method. The check sends no payloads or fork-choice updates. Running `beacon engine` without a checkpoint or state root retains the capability listing.

A match establishes that the Engine reported the expected canonical block and answered one state query at check time. It cannot establish full trie availability, execution validity of subsequent payloads or independent consensus finality. Gloas and later checkpoints need separate handling for their split payloads. The check cannot start execution sync. A missing ancestor requires an execution client with the correct chain and state before execution-checked follow can proceed.

## Wait for an independently syncing Engine

For `blocks` and `follow` with a trusted `--state-root` and an execution
endpoint, `--payload-retries N` allows one to six additional attempts for
each payload. The default is zero retries. Each attempt submits the same
payload to the same endpoint with a fresh JSON-RPC ID. The delays start at
250 ms and double, for at most 15.75 seconds of sleep per payload in
addition to the requests themselves.

Only `SYNCING` and `ACCEPTED` with null `latestValidHash` and
`validationError` can trigger another attempt. A pending response never
authorizes a fork-choice update or a checkpoint write. A final `VALID`
response must carry the exact expected hash, and Bogota imports still
require inclusion list satisfaction. Invalid responses, transport failures
and timeouts abort the replay. This option cannot bootstrap an empty
execution database.

## Waiting for a fork-choice update

After a long historical replay the execution client may need extra time to
commit its database. With `blocks` or `follow` and `--update-forkchoice`,
`--forkchoice-timeout-ms N` sets the deadline for each final Engine
fork-choice request. The default is 45,000 ms. The accepted range is
1 to 300,000 ms. Other Engine calls retain their own deadlines.

The client sends a single update even when `--payload-retries` is set.
On timeout it reports the method and deadline, leaves the previous
checkpoint intact and publishes no new archive range. The execution client
may still commit the update after the connection closes. Check the
execution head before resuming, or restore an isolated copy of the last
verified database and replay from its matching consensus checkpoint.

## Offline tests

```sh
python3 -B tests/engine_checkpoint.py build/beacon "$DEVNET" \
  --mainnet "$MAINNET_RUN" --execution "$ETH_CPP"
```

The standard suite replays signed Fulu devnet blocks 1–15 and checks the exact RPC sequence against a loopback mock. It covers a retained side branch, a missing canonical height, a reorganization just before the state read and a pruned state. Optional `--mainnet` reads `anchor.ssz` and `blocks/15976032.ssz` from a public capture.

Optional `--execution` starts the supplied eth-cpp executable with a fresh temporary database, a synthetic genesis and the devnet chain ID. The fixture first checks a missing public ancestor and the synthetic genesis. It then imports two empty sibling payloads and selects one. An unrestricted lookup can read contract code on the other branch. The preflight must reject that branch, accept its canonical sibling and leave the selected head and sync status unchanged. These checks do not demonstrate mainnet execution sync.
