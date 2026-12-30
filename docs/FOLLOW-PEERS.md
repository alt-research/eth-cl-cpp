# Alternate Beacon API sources

Use `--fallback-source URL` when a Beacon API advertises a finalized block
before one of its signed payload envelopes, blocks or selected data columns
is available. By default the primary supplies the finalized header, both
target roots and optional numeric ancestry hints. With
[`--verify-finality`](SIGNED-FINALITY.md), a verified sync committee proof
supplies the target instead. An alternate can supply only SSZ for a specific
block root. It cannot replace a missing header or proof.

Start with a trusted checkpoint and its independently verified state root.
These commands use the same retrieval rules.

```sh
build/beacon follow --config config.yaml --state-root "$TRUSTED_ROOT" \
  --source "$PRIMARY" --by-root --fallback-source "$SECONDARY" \
  --prefetch-envelopes 2 --watch --out next.ssz checkpoint.ssz

build/beacon-rest --config config.yaml --state-root "$TRUSTED_ROOT" \
  --follow-source "$PRIMARY" --fallback-source "$SECONDARY" \
  --fallback-source "$THIRD" --poll-seconds 12 checkpoint.ssz
```

Supply up to three distinct extra HTTP or HTTPS base URLs in priority order.
An optional path prefix is allowed. Use plain ASCII host and path components
without credentials, query strings, fragments, percent escapes or dot
segments. A primary HTTPS endpoint requires HTTPS for every alternate.
Trailing slashes, host case and explicit default ports do not distinguish
peers. Numeric follow and static REST snapshots cannot use this option.

## Retrieval and verification

The primary gets the first request for every object. On HTTP 404, 408, 429,
502, 503 or 504, a connection or name-resolution failure, or a timeout
before a response, the client tries the next source for that exact root.
Column requests preserve the selected indices. Each source gets one turn
in order before any retry. The usual 45-second request timeout is divided equally among the
configured sources. The existing 64 MiB response limit and prefetch windows
still apply. Adding sources creates no extra download workers.

By-root watch mode, including `beacon-rest --follow-source`, also handles
HTTP 500 as a server outage. For one-shot `beacon follow --by-root`, add
`--retry-root-reads` to enable this behavior. If no source supplies the
object, the client can retry the first source that returned 500, 502, 503
or 504. It waits 250 ms before the first retry and 750 ms before a second
if that source still returns one of these errors. Both delays and retries
must fit the remaining 45-second budget. A later 404 cannot turn a failed
read into a pending bid.

The client logs each `retry_root` with the root, zero-based source index
and delay. Only block, envelope and column GETs by root use these retries,
including prefetched objects. The client keeps the same request path and
column selection. This policy never repeats a slot hint, header or finality
proof request, a state transition or an Engine submission.

Redirects, TLS errors, partial transfers, other HTTP errors and empty HTTP
200 replies abort the read. The first nonempty HTTP 200 body goes through
the ordinary verifier. Invalid SSZ, wrong roots, bad signatures and failed
KZG or Engine checks abort the advance. The follower checks the block
message root before following its parent link and still verifies the signed
transitions in order. It never requests an envelope for a bid skipped by
the selected child.

Only unanimous 404 replies can leave the terminal envelope pending. A
transient failure mixed with missing responses cannot establish that result.
For a required parent envelope, watch mode and one-shot `beacon follow`
with `--retry-envelopes` make three primary-only retries after unanimous
404, waiting 250, 750 and 2000 ms. The maximum is
seven attempts per required envelope per advance. A missing block or
required column set fails the advance.

If an alternate was tried, stderr reports `fallback_attempts N fallback_downloads M`
once per advance. These count requests to alternate sources and nonempty
HTTP 200 bodies received from them, including speculative results. A download
can still fail verification. No URLs, response bodies or credentials appear
in the summary.

A rejected advance preserves the prior checkpoint, publishes no archive
range or REST head and issues no fork-choice update. The CLI stops and
`beacon-rest` retries from its retained view. Any previously submitted
payloads may remain in the execution database. Alternate sources establish
neither independent consensus on finality nor additional availability or
execution guarantees. Configure `--require-columns` or [Engine validation](REST-ENGINE.md)
separately.

## Offline regression

```sh
python3 -B tests/follow_peers.py build --cache ../eth-cl-refs/orb-devnet-1 \
  --vectors ../eth-cl-refs/vectors/tests --setup .deps/c-kzg/src/trusted_setup.txt
```

The [loopback test](../tests/follow_peers.py) uses the signed Orb prefix
through slot 135, including missed slots 131 and 132 and the skipped bid at
133. It checks recovery, exact checkpoint and archive bytes, failed attempts,
REST view retention and bounded retries after server errors. Two Fulu PeerDAS blocks
exercise parity columns 64 through 127 and rejection of a bad proof from
either the primary or an alternate.
