# Follow sync committee finality

`--verify-finality` obtains the target block and state roots from a signed
[light client finality update](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/light_client/finality_update.yaml).
It works with `beacon follow --by-root` and `beacon-rest --follow-source`.
Both require a trusted state root. The caller supplies the network configuration,
an accurate local clock and a recent trusted post-block state. Keep a separate
copy of that state. A state advanced past the last block through empty slots
cannot serve as this trust anchor.

```sh
build/beacon follow --state-root "$TRUSTED_STATE_ROOT" --by-root --verify-finality \
  --source "$BEACON" --prefetch-ancestry 4 --threads 6 \
  --require-columns .deps/c-kzg/src/trusted_setup.txt --prefetch-columns 2 \
  --out next.ssz checkpoint.ssz
```

This example uses the mainnet configuration and checks columns from Fulu
onward. Omit the column flags for earlier forks. Use `--config FILE` to
select a different network. With `--watch`, each successful advance replaces
the output file atomically. To restart, use that output as the next input,
its verified state root as the new trust anchor and a distinct output path.

During `--watch`, a temporary failure fetching the proof leaves the
checkpoint untouched. The CLI polls the same proof provider again after
`--poll-seconds N` (1 to 3600 seconds, default 12). A `retry_finality`
line identifies the retained slot and cause. This applies to HTTP 408,
429, 502, 503 and 504 and to connection, DNS or timeout failures before
any response. A decoded update with participation below two thirds, including zero,
also triggers another poll. The follower discards it before signature
verification and fetches no blocks for it. It never lowers the threshold.
A 404, malformed SSZ, failed signature or branch check,
or failed replay stops the CLI. A one-shot invocation always reports the
first failure.

The proof endpoint defaults to the block provider. An independent provider
can serve just the proof.

```sh
build/beacon-rest --state-root "$TRUSTED_STATE_ROOT" --follow-source "$BLOCKS" \
  --verify-finality --finality-source "$PROOFS" --poll-seconds 12 checkpoint.ssz
```

## What gets checked

1. The node computes the anchor state root and compares it with the supplied
   root. The anchor commits to its genesis validators root, genesis time,
   current sync committee and next sync committee.
2. Each poll requests `GET /eth/v1/beacon/light_client/finality_update` with
   `Accept: application/octet-stream`. The SSZ body is capped at 64 KiB. The
   client checks the content type, fork header, attested slot, signature slot
   and local clock. A response outside the two known committee periods fails.
3. The [verifier](../src/light.cpp) follows the
   [sync committee verification rules](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/altair/light-client/sync-protocol.md#validate_light_client_update).
   It requires at least two thirds of the committee, verifies the aggregate
   signature over the attested header, checks the execution commitments and
   verifies the finalized block root under the attested state root. It rejects
   an empty checkpoint, a rollback or a different header at the same slot.
   It never forces an optimistic update on timeout. Supported anchors and
   updates run from Altair through Heze. Izar has no sync committee.
4. The verifier supplies the target slot and both roots. This mode never
   consults `/eth/v1/beacon/headers/finalized`. The normal follower resolves
   ancestry back to the anchor, replays all signed blocks, checks the requested
   data columns and Engine results, and matches both roots before publication.
   The next poll uses committees from the resulting state.

The CLI prints `verified_finality` with the signature slot and participant
count after successful persistence, followed by the usual `source_finalized`
line. Invalid proofs fail the command before block downloads. The REST
follower retains its previous snapshot and retries on its polling interval.
There is no downgrade to an API assertion. `--fallback-source` supplies only
objects by root. It cannot override the proof.

The provider can withhold an update or return a valid older proof that
still matches the anchor. Monitor freshness separately. Verification
depends on the trusted state and the sync committee security assumptions.
It does not provide an independent gossip head, execute transactions,
or establish availability across the network.

## Tests

```sh
tools/dev.py --release follow-finality --devnet ../eth-cl-refs/devnet
make -j4 build/light-req-test
build/light-req-test ../eth-cl-refs/vectors/tests/minimal ../eth-cl-refs/devnet
```

The [loopback regression](../tests/follow_finality.py) uses a genuine Fulu to
Gloas transition from slot 15 to 16, with an update signed at slot 39. It
compares the published state with direct replay. It checks combined and
separate providers, failed proofs before and after publication, corrupt
blocks and envelopes, clock errors, malformed HTTP metadata, temporary
outages and retained archive bytes. In watch mode the fixture first sends
an unavailable response, then 21-of-32 and zero-vote masks. None triggers
a block request or a checkpoint write. A genuine proof advances to slot
16. The next zero-vote response leaves that state intact. A later bad
signature still stops the follower. A truncated zero-vote response also
stops the watch. The one-shot command rejects both masks immediately.
The [native tests](../tests/light_req.cpp) include minority
updates and a synthetic rotation of the trusted committee period. See the
[mainnet restart results](RESULTS.md#signed-finality-on-fulu-mainnet).
