# Execution validation for the checkpoint follower

`beacon-rest --follow-source` can check new payloads against a local execution
client before publishing a [checkpoint or event](REST.md#follow-finalized-checkpoints).
The default remains consensus-only replay. Start with a trusted SSZ state and
an independently obtained state root. The execution client needs the corresponding
execution history to return `VALID` for a descendant.

```sh
build/beacon-rest --config config.yaml --state-root "$TRUSTED_ROOT" \
  --follow-source "$BEACON" --poll-seconds 12 --port 5052 \
  --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret "$JWT_FILE" \
  checkpoint.ssz
```

Supply both Engine options together. The URL accepts only the exact IPv4
loopback form shown with a decimal port from 1 through 65535. Authenticated
calls bypass the proxy. The JWT file must be a regular file of at most 4096
bytes containing a hex-encoded 32-byte secret. A static checkpoint or archive
cannot use Engine validation. Startup verifies the trusted state before
contacting the Engine, then requires an authenticated capability exchange
before opening the REST listener.

The follower uses the same `engine_newPayload` version selection and checks
as `beacon follow`. The payload hash must match the locally reconstructed
execution block hash and the Engine must return `VALID` with a matching
`latestValidHash`. Optional `--bogota-time SEC` selects V6 at or after the
given payload timestamp on an Amsterdam-compatible chain. The pinned Orb
Izar network selects V6 automatically when advertised. As in historical
replay, V6 sends an empty inclusion list and requires a positive inclusion
verdict. There is no live inclusion-list collection.

An invalid response, unavailable Engine, failed transition or mismatched
target retains the last published snapshot and emits no event. The next
attempt starts again from that view. Payloads submitted before a later
failure may remain in the execution database. The server never calls
`engine_forkchoiceUpdated` or constructs proposals. Validating a payload
does not make it canonical on the execution client.

## Interpreting the flags

The [pinned Beacon API](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/types/primitive.yaml#L53-L62)
distinguishes the execution payload referenced by each response. A trusted
post-Merge starting checkpoint remains optimistic even after a successful
capability exchange. Execution results are local to a running follower.
Restarting from SSZ alone carries no validation record.

| Observation | `execution_optimistic` or `is_optimistic` |
| --- | --- |
| Pre-Merge state | False |
| Fulu or earlier post-Merge block | False after validation of that exact block's payload |
| Gloas or later block, header or state | Based on the execution parent of the bid, the `PENDING` branch |
| Head event, duties and node syncing | Conservatively true while a post-Merge terminal payload is missing or unverified |
| Finalized checkpoint event | Only clears post-Merge optimism for covered ancestry in this session |

If an ePBS terminal envelope returns 404, the signed checkpoint may advance.
A previously validated execution parent can make its block and state
non-optimistic while the head stays optimistic. A later verified child either
skips that bid or requires the signed envelope and its execution check. The
existing unsigned attestation-data endpoint still returns 503 for optimistic
heads. This service has no validator signing or peer fork choice.

`el_offline` is a conservative reachability indicator. It starts true without
an Engine. A successful handshake or payload validation records contact for
60 seconds. Disconnection clears that indication. Idle periods can expire it
because the service makes no background health probes. Losing contact never
invalidates an earlier execution verdict. Node health stays degraded at HTTP
206 by default since this service follows finalized checkpoints. An execution
verdict alone does not establish data availability. Use `--require-columns`
to enable separate column checks.

## Offline regression

The loopback Engine also holds responses for a late Gloas envelope at slot 16 and an Izar envelope at 134. During `SYNCING`, `INVALID` and a failed V6 inclusion check, the signed tip stays visible with its original SSZ state and the pending envelope stays unavailable. After `VALID`, the follower exposes the checked envelope and sends one `head_v2` completion. Repeating that poll causes neither another event nor another payload submission.

```sh
python3 -B tests/rest_engine.py build --devnet ../eth-cl-refs/devnet \
  --cache ../eth-cl-refs/orb-devnet-1
```

The [test](../tests/rest_engine.py) needs `build/beacon` and `build/beacon-rest`.
It uses a disposable authenticated loopback mock and signed fixture data. The
39-slot Fulu and Gloas capture covers V4, V5, explicit V6 activation, deferred
envelopes across restart, Engine rejection, outage, retries, exact terminal
SSZ, REST flags and SSE. Omit `--cache` to skip the extra Orb sequence. With
that option the test reconstructs the slot-130 state from genesis, follows
the two missed slots, observes the skipped slot-133 bid and retries a
`SYNCING` response for the slot-134 payload selected by slot 135. It checks
the exact envelope requests and V6 submissions. The mock checks the protocol
and response handling without executing transactions.

## Signed Orb replay with eth-cpp

The test requests the target envelope, columns and blobs before publication and expects 404. After the successful retry, it compares [the served tip data](REST-FOLLOW-DATA.md) with the saved envelope and all 64 columns and reconstructs the seven expected blobs independently from their systematic cells. The three JSON responses must agree on execution optimism and local finality.

Add `--fallback` to the following command to test [alternate sources](FOLLOW-PEERS.md). The primary returns HTTP 503 for the last block and 404 for its envelope and column list. The alternate serves the block and envelope on both attempts. Its column list is available only on the second attempt. The test checks that these are the only three requests to the alternate per attempt and that the same execution and publication checks pass.

The [paired REST regression](../tests/rest_engine_orb.py) uses the [8384 to 8415 capture and closed seed database](ORBIT.md#checking-orb-columns-from-slot-8384-through-8415). Run in the same shell as the capture. Omit all three execution arguments to exercise consensus-only behavior.

```sh
python3 -B tests/rest_engine_orb.py --client build/beacon-rest \
  --config "$config" --state "$state" --fixture "$fixture" \
  --execution "$el" --genesis "$genesis" --seed build/orb-seed/chain.sqlite
```

Withholding the final column list allowed 29 V6 submissions before the server retained slot 8384. Readers continued to see the original checkpoint with no head event. Restoring the list produced 30 V6 submissions on retry, the exact slot 8415 state bytes, a matching signed block, one `head` and one `head_v2` with a full payload. Both events reported the same execution optimism. The local execution client remained at canonical height 7946, including after restart. The test checks every submitted slot and execution hash and rejects any fork choice update.
