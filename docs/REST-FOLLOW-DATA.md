# Signed payloads and data at the followed head

`beacon-rest --follow-source` retains the signed payload envelope for its
current Gloas or later head as soon as the follower has checked it. Add
`--require-columns` to retain the selected data columns and recover the
corresponding blobs. Both features use the locally replayed branch. An
upstream header alone cannot populate any of these routes.

```sh
build/beacon-rest --config config.yaml --state-root "$TRUSTED_ROOT" \
  --follow-source "$BEACON" --poll-seconds 12 \
  --require-columns .deps/c-kzg/src/trusted_setup.txt checkpoint.ssz
```

Use `GET` or `HEAD` with `head`, the current block slot or the exact block
root as `{block_id}`. The server accepts JSON and SSZ through the `Accept`
header. The stored signed envelope is returned byte for byte for
`application/octet-stream`.

| Route | Available data |
| --- | --- |
| `/eth/v1/beacon/execution_payload_envelopes/{block_id}` | Signed Gloas, Heze or Orb Izar envelope after validation |
| `/eth/v1/debug/beacon/data_column_sidecars/{block_id}` | Supplied, verified Fulu or later columns, optionally filtered by `indices` |
| `/eth/v1/beacon/blobs/{block_id}` | Blobs in commitment order, optionally filtered by `versioned_hashes` |

The [pinned envelope API](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/execution_payload/envelope_get.yaml)
names Gloas and Heze. The server also supports the existing Orb Izar
encoding, with the post-quantum signature in the JSON `signature` field.
Fulu embeds the execution payload in the signed beacon block and has no
separate envelope.

## Publication and late arrivals

The follower verifies a new signed block against the prior checkpoint and
checks both target roots. It verifies the envelope's block binding, bid,
signature and execution hash. Configured [Engine validation](REST-ENGINE.md)
must also succeed. A failed check leaves the last snapshot intact.
The initial trusted state, even with a supplied `--block`, has no followed
data until the first successful advance.

A missing terminal envelope can leave the signed block visible with HTTP
404 on all three data routes. Speculative columns are discarded in this
case. If the next poll confirms the same block and state roots, the server
tries the pending envelope again using the configured [sources](FOLLOW-PEERS.md).
An invalid late envelope or column response leaves the tip pending. A valid
delivery replaces the snapshot atomically and sends a `head_v2` update.
It leaves the legacy `head` and `finalized_checkpoint` streams unchanged.
If a child arrives first, its bid determines whether the parent envelope
is required. An available terminal envelope does not imply the next child
will select it.

Only the current head is retained. Replacing it removes the previous
slot and root from these routes, including when the new envelope is pending.
In-flight responses pin their original immutable snapshot through the final
socket write. History and serving from stored files remain separate
[archive features](REST.md).

The [execution flag](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/types/primitive.yaml#L53-L67)
for a payload or its columns reflects the block's own payload. Without a
local Engine verdict these responses remain execution-optimistic. The
`finalized` flag follows the local consensus checkpoint. An upstream claim
of finality cannot set it.

## Versioned head events

Subscribe to the [pinned `head_v2` topic](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/eventstream/index.yaml#L63-L75)
to follow the local payload view as well as the block root.

```sh
curl -N -H 'Accept: text/event-stream' \
  'http://127.0.0.1:5052/eth/v1/events?topics=head_v2,finalized_checkpoint'
```

Each update wraps the signed head's fork name in `version` and the event
fields in `data`. Before Gloas, `payload_status` is always `full`. From
Gloas onward, including Orb Izar, it describes the local payload view of
the checkpoint selected by the primary source.

* `empty` means the local head lacks its signed terminal envelope. A
  missing response leaves the bid unresolved. It cannot prove a later
  child will skip the payload.
* `full` means the local follower has authenticated the envelope and its
  execution hash and passed any configured column and Engine checks.
  Without local execution validation the post-Merge event still reports
  `execution_optimistic: true`.

The follower does not run independent peer fork choice. An event provides
no assurance of network-wide availability or eventual payload inclusion.

If a pending envelope arrives late, a second `head_v2` record reports
`full` at the same slot, block root and state root. A rejected signature,
proof, execution result or conflicting header produces no update. A poll
covering several blocks publishes only its checked terminal head. Mixed
subscriptions receive `head`, `head_v2` and `finalized_checkpoint` in that
order when each applies.

`epoch_transition` records whether the head moved into a later epoch
since the previous snapshot. It is false on same-slot completion.
`current_epoch_dependent_root` is the block root immediately before the
previous epoch and `next_epoch_dependent_root` is the one immediately
before the head's epoch. These come from the verified state's block-root
history, with the genesis block root used on underflow. Missing history
suppresses the record.

## Data bounds

Without `--require-columns`, the two availability routes return 404. With
it, an authenticated block with zero commitments returns empty lists.
Otherwise exactly 64 indices are verified. The default columns 0 through
63 contain the original blob cells. Other selections use c-kzg recovery.
Every reconstructed commitment must match the signed block. The debug route
serves only the supplied columns, in ascending order. Asking for an
unsupplied index returns an empty list.

The follower stages only the target's additional data. Each envelope and
each selected SSZ column response is bounded by the existing 64 MiB HTTP
limit. Recovered blobs are bounded to 64 MiB per snapshot. These limits
exclude the checkpoint, signed block, working memory and active readers.

## Offline regression

```sh
python3 -B tests/rest_events.py build --devnet ../eth-cl-refs/devnet
python3 -B tests/rest_follow_data.py build --cache ../eth-cl-refs/orb-devnet-1 \
  --columns build/public-columns-orb --vectors ../eth-cl-refs/vectors/tests \
  --setup .deps/c-kzg/src/trusted_setup.txt
```

The [event test](../tests/rest_events.py) checks Fulu and Gloas versioned
heads, late completion at the slot 16 upgrade and one local finality event
with eight subscribers. The [data test](../tests/rest_follow_data.py)
uses Orb slots 1 and 2, the signed 7813 to 7814 transition and two Fulu
PeerDAS blocks. It checks
signature and proof failures, a delayed envelope after a 404, alternate
source downloads, retention after a failed advance, eviction after
replacement, exact SSZ and JSON responses and Izar `head_v2` updates.
It exercises both halves of the Orb matrix against eight public blobs
and compares four
Fulu blobs recovered from parity cells with the original systematic cells.
It runs without an execution client.
