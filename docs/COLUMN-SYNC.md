# Recover an Orb block's blobs from verified peers

`sync_columns` accepts a checked Gloas or later block, its independently verified message root, the genesis validators root, up to 128 peer exchanges and the Ethereum KZG setup. It asks each peer for missing indices by block root. The caller supplies the peers, their candidate indices and stream deadlines. The client accepts incomplete coverage from a peer, discards an entire response after a protocol error or failed proof, and stops when it has 64 distinct authenticated columns. Repeated offers cannot contribute an index twice.

The [recovery code](RECOVER-COLUMNS.md) verifies the commitments and reconstructs all 128 columns. A nonempty bid with fewer than 64 authenticated columns fails. An empty bid requires no requests. The library does not implement peer selection, public gossip or a sampling policy.

## Check columns during follow

Start with a trusted Fulu or later checkpoint and a source that exposes the [debug sidecar endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/debug/data_column_sidecars.yaml).

```sh
build/beacon follow --config config.yaml --state-root "$TRUSTED_STATE_ROOT" \
  --source "$BEACON" --by-root --prefetch-envelopes 3 --threads 4 \
  --require-columns .deps/c-kzg/src/trusted_setup.txt --out checked.ssz start.ssz
```

With `--require-columns`, the default set is indices 0 through 63. Choose a different set with `--column-indices LIST` on `beacon follow`, [`beacon-rest --follow-source`](REST.md#follow-finalized-checkpoints) or the [range requester](RANGE-CLI.md). Supply exactly 64 distinct decimal indices from 0 through 127, separated by commas. The client sorts the list before making requests. For example, to request the odd indices, add this option to the command above.

```sh
--column-indices "$(python3 -c 'print(",".join(map(str, range(1, 128, 2))))')"
```

The follower requests the selected indices by beacon block root for each new blob-bearing Fulu block or authenticated Gloas or later envelope. Fulu sidecars include the signed header, the ordered commitments and their inclusion proof. The follower binds each of them to the signed block. On a 128-column network, indices 0 through 63 contain the original blob data. The other 64 carry parity cells. Responses can arrive in any column order. The client requires exactly one sidecar for every requested index, checks the slot and block root, then verifies every cell proof against the ordered commitments from the block or signed bid. Each worker passes multiple columns to c-kzg. The [benchmark](RESULTS.md#checking-column-proofs) measures the effect on proof verification.

This check runs before `engine_newPayload` for the corresponding payload. From Gloas onward it also applies to a pending parent selected after restart. A skipped bid or empty commitment list needs no column request. A missing terminal envelope follows the [pending envelope rules](ORBIT.md#follow-and-restart). With an envelope present, missing or invalid columns stop the advance. No checkpoint, archive range or fork-choice update is published for the failed advance. Earlier verified payloads may already have reached the Engine.

With `--by-root --require-columns FILE`, add `--prefetch-columns N` to overlap up to four sidecar list downloads. The default of one fetches a list only after validating the corresponding signed Fulu block or later envelope. Higher values use the backward walk to identify blob-bearing Fulu blocks and later bids selected by child blocks, including a pending anchor. The follower checks each block message root before planning downloads. The column window is independent of `--prefetch-envelopes`. Each window holds at most four requests and each HTTP response is limited to 64 MiB.

Downloads can finish out of order. The follower verifies signatures, checks KZG proofs and submits payloads in chain order. When the terminal envelope returns HTTP 404, the follower discards that bid's speculative column response, including any download error, and keeps the bid pending. See the [Orb timing comparison](RESULTS.md#fetching-signed-orb-columns) for when overlap helps.

The flag implements a local retrieval policy for the [Gloas payload availability check](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/fork-choice.md#modified-is_data_available). The source may custody only some indices or prune historical data. A failure to retrieve the requested set does not establish block invalidity. This single-source policy cannot establish availability across the network. Without the flag the follower omits the request and proof checks.

Add [`--archive-dir DIR`](ARCHIVE.md#published-layout) to retain the verified sidecars. The follower orders them by index before publishing each `columns/SLOT.ssz` list. Without an archive it discards them after verification. The [range requester](RANGE-CLI.md) supports the same two flags over negotiated peer streams and can reuse a follower's published column files as responder input.

With [`--column-peer PATH`](RANGE-CLI.md#additional-column-peers), the range requester can fill gaps from additional providers of the selected indices. The HTTP follower continues to use its configured Beacon API. The independent recovery command below can use parity columns as well.

For a [checked mainnet run](RESULTS.md#fulu-mainnet-with-verified-columns),
the follower used the following settings from a trusted Fulu checkpoint.
The endpoint must retain the full interval through its current finalized
target. Each restart requires the verified root of the saved state.

```sh
build/beacon follow --state-root "$TRUSTED_STATE_ROOT" \
  --source https://ethereum-beacon-api.publicnode.com --by-root \
  --prefetch-ancestry 4 --threads 6 --require-columns .deps/c-kzg/src/trusted_setup.txt \
  --prefetch-columns 2 --out next.ssz --archive-dir archive start.ssz
```

### Recover a partial Beacon API reply

With `beacon follow --require-columns SETUP --recover-columns`, a correctly
encoded list containing 1 to 63 requested indices can trigger one further
request. The client first verifies all returned cells, then requests the
same number of other indices as are missing, starting at the lowest unused
index outside the configured selection. This second request goes to the
primary source by block root. A truncated SSZ list, duplicate, unexpected
index or bad proof is fatal. An empty or incomplete second response is
also fatal.

After authenticating 64 distinct columns, the follower recovers the rows
with c-kzg, checks each blob commitment and verifies the original selection
again with the reconstructed columns. The archive retains exactly the
configured indices. The log records the slot, block root and count under
`recovered_columns`. Recovery is opt-in and independent of prefetching.
The [Fulu regression](../tests/follow_fulu_columns.py) compares the resulting
SSZ with official sidecars and checks the Engine call order and rollback.

### Rebuild from full blobs

Use `beacon follow --require-columns SETUP --recover-blobs` when the
source serves full blobs but stores fewer than 64 columns. This option
and `--recover-columns` are mutually exclusive. Only a valid, nonempty
partial response triggers a binary GET to
`/eth/v1/beacon/blobs/{block_root}` on the primary source. The maximum
response size is 131,072 bytes per signed commitment, capped at 64 MiB.
The follower checks the exact length and recomputes each commitment
in order with c-kzg. It retains the supplied columns, fills the gaps,
then verifies all 64 selected sidecars before archival or Engine submission.
An empty list, a malformed response or a bad proof still fails the import.
`recovery_blobs` reports the number of full blobs used and
`recovered_columns` reports how many indices were reconstructed.

### Derive all selected columns from blobs

When the debug sidecar API is unavailable, use
`beacon follow --by-root --require-columns SETUP --columns-from-blobs`
on a Gloas or later checkpoint. This explicitly selects the blob endpoint
for the entire replay. It never requests sidecars. It cannot be combined
with column prefetch or either partial recovery option. Fulu requires
header inclusion proofs which this path does not supply.

The client groups distinct bid commitments in order of first appearance,
requests at most six versioned hashes per GET and requires exactly one
full blob per requested hash in that order. It checks each commitment,
restores repeated rows at their original positions and verifies
the complete selection before archival or Engine submission. A successful
`source_blobs` line records the input count for each `verified_columns`
line. These columns were derived locally. They provide no measurement
of how many sidecars peers could serve.

The follower issues blob requests in order. Once a response has the
expected length, one reusable worker can fetch the next batch for that
same bid while the caller runs KZG checks. Only one request is in flight.
A short response stops further reads. If a commitment fails, the follower
waits for any pending read, discards its result and reports the earlier
failure. Neither the archive nor the checkpoint advances on failure.

The [paired test](../tests/compare_blob_batches.py) replays recorded
Orb 1 slots 7,813 and 7,814 on two CPUs with a loopback Beacon API and
mock Engine. It checks the exact state and archived columns for the
six-plus-one and six-plus-two blob batches. Each timing includes the
follower process, KZG verification and archive writes. CPU time covers
the follower alone. The optional delay is applied to each of four blob
requests. At most two delays can overlap computation.

| [Four alternating pairs](results/orb-blob-overlap.jsonl) | Median wall s, previous / current | CPU s, previous / current | Current wall wins |
| --- | ---: | ---: | ---: |
| No added delay | 8.503 / 7.576 | 12.188 / 11.157 | 2/4 |
| 100 ms per blob GET | 8.237 / 7.550 | 11.514 / 10.993 | 4/4 |

Run-to-run variation exceeded the 200 ms available to hide injected
delay. The medians compare whole builds on a shared guest and cannot
isolate the benefit of overlap. The [live Hegotá check](HEGOTA-1.md)
used a real Engine and public blob responses.

## Offline command

```sh
make -j4 build/column-sync
build/column-sync CONFIG STATE STATE_ROOT BLOCK ENVELOPE KZG_SETUP \\
  SUBSET_A.ssz SUBSET_B.ssz --expect-columns ALL.ssz --expect-blobs BLOBS.ssz \\
  --out-blobs NEW.ssz
```

The CLI verifies the trusted starting state, signed child transition, signed envelope, execution block hash and KZG proofs. It attaches an independent [in-memory responder](COLUMN-RESPONDER.md) to each SSZ subset. The responders exchange framed SSZ-snappy requests and responses. The command makes no network calls and does not execute transactions. Each input subset contains a Beacon API SSZ list of data column sidecars. The total size of those files is capped at 64 MiB.

The three trailing options are independent. The optional reference sidecars must include every index exactly once. The program reconstructs the list in the reference order and compares the entire encoding. A reference blob file is a concatenation of 131,072-byte blobs in commitment order. An output file must be new. The tool publishes it only after all requested comparisons pass.

## Public Orb check

```sh
python3 -B tests/column_sync.py build/column-sync --cache ../eth-cl-refs/orb-devnet-1 \\
  --columns build/columns-7814 --download --parent STATE_7813.ssz
```

Use a new output directory for the first capture. Omit both `--download` and `--parent` to replay locally. The public node may restrict access to historical states. With no `--parent`, the download also requests slot 7,813. The test requires its hash tree root to equal `0xb5cfe4004ba15e82d70dfc06a8d1cce6fadc122947d69df63ee9dab680c1fe8d`.

The replay uses the public slot 7,814 block and payload envelope. The two SSZ lists for indices 64–95 and 96–127 came from the same Orb Beacon API. Together they reproduced all eight blobs, SHA-256 `acb6e3b5fa362f11fb5bba3f1bb03ccae2da4e21135fc501d24a23da4e4d5d8c`, and the complete independently fetched 128-column list. The test also rejects replacement of an existing output, repeated insufficient subsets, a changed proof, an incomplete reference list and a duplicate reference index.

`make test-recover-columns` covers eight signed upstream gossip fixtures. Each run also exercises interrupted responses, invalid proofs, duplicate and truncated frames, empty responses, overlapping custody and recovery from two partial responders.

To include the slot-7813 envelope and columns, add `--with-parent-columns` during the initial download. With that capture and the [Orb prefix](ORBIT.md), run the [offline suite](ORB-TESTS.md) named `orbit_availability`. It checks both lookup modes, verifies the seven-blob parent and eight-blob child, accepts reordered sidecars, skips a blob-free block and checks checkpoint preservation on twelve failures. Run `make test-column-subset` for signed minimal Gloas and Izar vectors with one and fifteen blobs.
