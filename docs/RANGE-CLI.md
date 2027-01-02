# Range sync

`range-sync` runs the [range client](RANGE-SYNC.md) against [native libp2p peers](LIBP2P.md) or a [verified archive responder](ARCHIVE-REQ.md) over Unix stream sockets. Optional Engine API calls use the same authenticated client as `beacon`.

For outbound TCP, pass `--peer-enr ENR` or `--peer-cache DIR` and the trusted roots. The requester negotiates Noise and a stream multiplexer, checks Status and reuses the selected connection for subsequent requests. Only the Unix transport supports serving archives and separate lists of providers by request type.

## Select peers from a signed directory

Import signed records into a [peer directory](PEER-DIRECTORY.md) before the run.
For a target with independently known block and state roots, use

```sh
build/beacon-peers --cache "$DIR" "$RECORDS"
build/range-sync --config "$CONFIG" --peer-cache "$DIR" --wall-clock \
  --state-root "$TRUSTED_STATE_ROOT" --target-slot "$SLOT" \
  --target-root "$BLOCK_ROOT" --target-state-root "$POST_STATE_ROOT" \
  --out next.ssz checkpoint.ssz
```

Without `--peer-id`, the requester defaults to trying up to eight
identities from a read-only snapshot. It checks the cache and all ENR
signatures, excludes conflicting records, and requires a signed TCP endpoint
and the current fork digest for the checkpoint network. The clock comes
from `--wall-clock`, `--current-slot N` or, by default, the target slot.
The default order prefers agreement on the next fork, then breaks ties by
discovery node ID. In custody mode the data peers are first ranked by
advertised group count. Address and port checks apply before the candidate limit.
`--column-indices custody` also [checks distinct column coverage](#select-column-indices)
before reserving identities.
`--allow-loopback` restricts the entire selection to loopback for testing.
An invalid snapshot or an empty selection fails before dialing.

To pin identities, add one or more `--peer-id ID` arguments in the desired
order. The requester then uses only those IDs. An unavailable ID fails the
run. Keep `--peer-enr` separate from both cache options. The requester never
refreshes the directory during replay. The selected peer ID appears as
`libp2p_peer` on success.

### Exclude previously selected TCP peers

Add `--peer-attempt-log "$WORK/tcp-attempts.log"` to a `--peer-cache`
request and reuse that file on later runs. Automatic selection skips
logged discovery IDs before applying the candidate limit, including
when selecting proof and custody peers. If you pin peers with `--peer-id`,
one previously logged ID rejects the entire list before dialing.
Omitting the option preserves ordinary peer selection.

By default the requester reserves **every selected identity** in order before
starting sync. This includes unused fallback peers and deferred reserves.
A failed sync, an early validation failure during sync or a crash can
therefore leave entries for peers that received no TCP connection.
The records describe reservations. Use `status_requests` and the peer
diagnostics to inspect actual negotiation.

Add `--reserve-on-dial` for automatic custody selection with
`--peer-attempt-log` and either `--retry-columns` for by-root lookups
or both `--retry-ranges` and `--defer-reserves` for range requests. The
requester keeps the same exclusive lock but appends and syncs one
identity just before its first exchange. A failed connection consumes
that identity. Repeated requests on the session cost no further writes.
A storage failure aborts the run. This mode trades an extra sync per
contact for keeping undialed peers available after a failed proof or a
successful short replay. It never makes a previously logged ID eligible.

Use a dedicated file outside the peer cache and output archive, separate
from checkpoints, configuration and other inputs. Its parent directory
must exist. The client takes an exclusive lock, appends the discovery
node IDs and syncs the file and directory before any dial. Each line
contains `0x`, 64 lowercase hex digits and LF. The file holds up to
65,536 unique IDs. Multiple links, malformed entries or a busy lock
fail the run. The log shares the
[discovery log format](DISCOVERY.md#remember-discovery-attempts-across-restarts).
Use separate files to keep UDP discovery attempts independent of TCP
selection. This option is unavailable with raw ENRs or Unix sockets.

### Limit the time spent connecting

For native peers, `--dial-timeout-ms 3000 --timeout-ms 16000` allows
three seconds for TCP, Noise and mux negotiation combined. The initial
Status exchange must still finish within 16 seconds of starting the
connection. Later RPCs each get their own 16 seconds. This follows
[Prysm's practice of bounding connection setup](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/p2p/sender.go#L37-L41).
The default uses the entire stream deadline. A shorter deadline may
exclude slow peers. It does not change which errors permit retries.

### Rotate unavailable proof services

With automatic cache selection, `--split-finality` and a dedicated
`--peer-attempt-log`, pass `--proof-batches 2` to permit one new
selection when the proof pool is unavailable. The default is one
batch and the maximum is three. Each batch includes both proof and
data candidates, up to eight identities by default. The log excludes
the entire previous selection by default. With `--reserve-on-dial` it
excludes only identities already reserved before an exchange.

The requester rotates only when every proof candidate was unavailable.
It recognizes a refused or timed-out TCP dial, a close or reset before
the first byte of the plaintext multistream greeting, an unsupported
RPC or a recognized pre-response disconnect. Closing the negotiated
Status stream before its first response byte also counts as unavailable.
The same close after one byte is a truncated reply and blocks rotation.
A dedicated LightFinality service can also return one fully decoded
`ResourceUnavailable` frame (code 3) followed by clean EOF.
A partial greeting,
malformed token or failed Noise handshake prevents rotation even if the
last candidate closes immediately. The requester closes the sessions, reloads
the input and checks the same trusted state root. A malformed proof,
stale target, generic I/O error or data transfer failure cannot trigger
another batch. An `exhausted_proof_batch` diagnostic precedes each
new selection. Successful peer indices and counters describe the
last batch. Keep the log and stderr for earlier attempts.

### Follow consecutive finalized ranges

Use `--finality-rounds 2` to advance twice in one process. For a Fulu
checkpoint with a signed peer directory and a trusted KZG setup, run

```sh
build/range-sync --config "$CONFIG" --peer-cache "$DIR" --wall-clock \
  --split-finality --proof-peers 4 --proof-batches 2 --finality-rounds 2 \
  --peer-attempt-log "$WORK/tcp-attempts.log" --state-root "$TRUSTED_STATE_ROOT" \
  --require-columns "$SETUP" --column-indices custody --column-range-slots 4 \
  --retry-ranges --defer-reserves --out "$WORK/latest.ssz" checkpoint.ssz
```

The default is one round. An explicit count of 1 through 16 requires
automatic split selection, a dedicated attempt log, an output file and a
wall clock. Only loopback fixtures can substitute a fixed current slot.
Each round verifies a fresh committee proof, replays the signed range,
commits the checkpoint and prints a summary. The client closes all sessions
and waits until at least the third slot after the next epoch boundary
relative to the proof's signature slot. A historical proof can put that
deadline in the past. Selection then excludes all prior reservations.

With automatic custody selection and `--defer-reserves`, by default even unused
reserves count as attempted. To keep providers available for later
rounds, the requester divides the number of peers advertising at least
64 columns by the number of remaining rounds, rounding up. It takes
that many of the strongest providers and fills remaining places with
smaller custodians. If every provider offers at least 64 columns, it
keeps at least two for retries when available.

When the eligible TCP identities can cover the proof budget and two
data peers per remaining round, the requester also divides the total
identity budget. It caps data reservations at the smaller of the
per-round TCP share minus the proof budget and the per-round share of
remaining custodians, rounding both shares up. It still keeps at least
two data peers when available and enough of the selected prefix to cover
64 columns. For example, with 15 eligible custodians, two proof peers
and a six-peer limit, three rounds can reserve five identities each.
Reserving six twice would leave only one data peer for the last round.
Proof retries recalculate the share without advancing the round. The
last round has no such limit.

The last committed state and its verified root anchor the next round.
Proof retries reload that checkpoint from disk. A stale proof, exhausted
directory or failed replay stops the process with a nonzero exit code.
Earlier commits remain valid. The `finality_round` line counts completed
rounds and reports how many decoded signer keys the process retained.
Every reuse checks the current registry's full compressed key. Committee
assignments, peer claims and branch state are rebuilt each round.

This mode follows finalized checkpoints. It does not subscribe to head
gossip. The example leaves execution unchecked.

## Run a capture

Build the CLI and create the example archive from the [archive guide](ARCHIVE.md). With the single Gloas range from slots 1 through 39, run

```sh
make -j4 build/beacon build/range-sync
data=../eth-cl-refs/devnet
build/range-sync --config "$data/config.yaml" \
  --state-root 0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778 \
  --target-slot 39 \
  --target-root 0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e \
  --target-state-root 0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed \
  --out build/received.ssz --archive-dir build/received-archive \
  "$data/states/start.ssz" build/gloas-archive/ranges/*
cmp build/received.ssz "$data/states/before.ssz"
```

Provide independently trusted roots and a target slot containing a block. Supply the starting state followed by one or more contiguous published range directories in forward order. Select only one branch if ranges overlap. Keep output paths separate from the source archive. Both persistence options are optional.

The peer replays the archive before serving. The client independently loads the same anchor, requests blocks and envelopes, verifies signed transitions and checks both final roots. Reported exchanges count request attempts, including fallback and column requests. Peak buffered bytes count the client's queued SSZ data.

## Select a target using signed finality

Instead of supplying the three `--target-*` arguments, choose one proof
source and a trusted clock. For a mainnet post-block checkpoint, run

```sh
build/range-sync --config "$CONFIG" --peer-cache "$DIR" --peer-id "$ID" \
  --state-root "$TRUSTED_STATE_ROOT" --wall-clock --peer-finality \
  --slots-per-request 64 --require-columns "$SETUP" --column-source "$BEACON" \
  --out next.ssz checkpoint.ssz
```

The client verifies the starting state before contacting a peer. With
`--peer-finality`, it negotiates Status and requests a single
`LightClientFinalityUpdate` from the selected peer. It checks the response
context, finality branch, execution branches, committee supermajority and
signature against the trusted state. It rechecks the peer's advertised head
and finality against the resulting target. An invalid proof ends the run.
Status alone cannot select a target.

A Status-compatible peer may explicitly decline the optional finality
protocol with a multistream `na`. Only when this happens before sending
the request does `--peer-finality` try the next candidate with a fresh
Status. A malformed negotiation, reset, empty update or invalid proof
is fatal. By default `--split-finality` reserves one fixed proof peer.

By default, for forward sync with `--peer-finality` or `--finality-source`, the first
block peer may send a reset, GOAWAY or Goodbye before the first block
response byte, or return an empty first
interval that spans the proven target. If another candidate remains and
there is no separate `--range-peer` list, the requester keeps the verified
proof and negotiates Status with the remaining candidates in order. It
starts again from the original checkpoint using the new provider's history
floor. Both Status claims still have to agree with the replay. This can
happen only once. An invalid response, partial frame, later reset or
failed replay is fatal. An empty interval ending before the target keeps
the same peer because the interval could contain only missed slots.

Use `--split-finality` for separate light client and block services. At
least two peers must qualify. The first candidate supplies only Status and
a finality update. To pin the services in that order, run

```sh
build/range-sync --config "$CONFIG" --peer-cache "$DIR" \
  --peer-id "$LIGHT_ID" --peer-id "$BLOCK_ID" --split-finality \
  --state-root "$TRUSTED_STATE_ROOT" --wall-clock --require-columns "$SETUP" \
  --column-source "$BEACON" --out next.ssz checkpoint.ssz
```

For more than one light service, use `--split-finality --proof-peers N`.
The first N identities are reserved exclusively for proofs. Choose 1 to 7
and leave at least one data peer, or two with `--retry-ranges`. With
automatic custody selection and N greater than one, the client prefers
proof candidates advertising fewer custody groups. Explicit peer IDs
keep their given order.

A failed initial Status or clean refusal to negotiate LightFinality can
advance within the proof list. A reset, GOAWAY or Goodbye from a dedicated
proof peer before the first response byte also moves to the next dedicated
peer. Even a single response byte rules out that disconnect retry.
A complete code 3 reply can advance to the next dedicated service.
The same reply from a combined proof and data peer ends the run.
Other error codes, trailing data, a partial update,
invalid proof or ordinary I/O error ends the run. If the proof list is
exhausted, only the [batch rotation rules](#rotate-unavailable-proof-services)
can start a new selection. After verifying the update, the
client skips unused proof identities and negotiates a fresh Status
with the first data candidate. Both accepted peers' finality claims are checked
against replay when they fall in the range. Only the block provider's
history floor affects the starting slot. For local streams supply the
first proof socket with `--stream-socket` and one `--sync-peer` per
additional proof service, then one per block candidate. The
[mainnet run](LIBP2P.md#mainnet-proof-and-column-failover) used three proof
candidates and two data candidates.

For peers without light client service, replace `--peer-finality` with
`--finality-source "$BEACON"`. The client verifies the signed SSZ update
from that Beacon API before opening a Status stream. This choice is separate
from the source of sidecars. By default all three modes require a strictly newer finalized
block, an Altair through Heze post-block anchor with the required sync
committee, and either `--wall-clock` or `--current-slot N`. They exclude
`--post-block-state`, local archive inputs and server mode. A proof may
establish a valid older checkpoint without establishing the latest head.

The `verified_finality` output includes the final block slot and root,
signature slot and number of participants. The client prints it only after
the signed replay matches both roots and checkpoint publication succeeds.
Use the resulting `state_root` with the new state file on restart.
`tools/dev.py --release follow-finality --devnet PATH` exercises both
transports, reverse ancestry requests, bad proofs and publication rollback.
Run `python3 -B tests/range_finality.py build "$DEVNET" --native build/libp2p-native`
to additionally check the signed 39-block test chain through two loopback
go-libp2p identities. The Yamux peer serves the proof and the Mplex peer
serves blocks and envelopes. The test checks both stream traces and the
exact output bytes at the proven target, slot 16.

## Replay a signed candidate head

Add `--attested-head` to `--peer-finality` or `--split-finality` for a
bounded replay through the attested header in a peer's light client
finality update. Start with a trusted post-block state. For example,
with a signed peer directory on Fulu, run

```sh
build/range-sync --config "$CONFIG" --peer-cache "$DIR" --wall-clock \
  --split-finality --proof-peers 5 --attested-head --peer-limit 16 \
  --peer-attempt-log "$WORK/attempts" --state-root "$TRUSTED_STATE_ROOT" \
  --require-columns "$SETUP" --column-indices custody --column-range-slots 4 \
  --retry-ranges --defer-reserves --finalized-out "$WORK/finalized.ssz" \
  --out "$WORK/candidate.ssz" checkpoint.ssz
```

The sync committee must sign the attested header with a supermajority.
The proof must finalize the exact starting block or a newer block.
The attested block must be later still. Replay checks the signed tip's
block and state roots, the post-state's finalized checkpoint and the
finalized block's root in recent history. A proof outside that history
cannot complete the replay. Status only checks peer compatibility.

`verified_finality` identifies the finalized block. The separate
`attested_head` line labels the candidate unfinalized. The ordinary
`slot`, `block_root`, `state_root` and optional SSZ output refer to the
candidate. Keep the finalized checkpoint as the restart anchor. The
candidate requires a new output path and cannot overwrite an existing
file. Replays may validate payloads with an Engine, but reject
`--update-forkchoice`. A signed candidate can
lag the network or lose fork choice.

Use `--max-attested-lag 8` to accept only a signed candidate at most
eight slots behind your clock at proof selection. The limit is optional
and must be positive. The signature slot is later than the attested slot,
so one slot is the tightest possible limit. Each proof must first pass
all signature, finality and Status checks. If a valid proof is too old,
split mode can try the next dedicated proof peer within this batch.
Excess lag cannot trigger a fresh batch. If no proof meets the limit,
the client stops before fetching blocks or publishing checkpoints.
Replay takes additional time. The limit does not bound lag at completion.

With `--finalized-out`, a successful run also prints `finalized_state_root`.
Pass that value as the next `--state-root` and use `finalized.ssz` as the
input. Choose fresh, distinct output paths on each run. The restart file
contains the post-state at the proven block, even if the proof finalizes
the input itself. Omitting the flag leaves only the candidate output.

Add `--finality-rounds 2` to the example above to repeat with fresh
peers. The [usual round limits and clock requirements](#follow-consecutive-finalized-ranges)
apply. In this mode both output paths are required. The first round
writes the named files. The next writes `candidate.ssz.2` and
`finalized.ssz.2`, then the suffix increases with each round. The client
checks all output names for collisions before reserving peers.

Each continuation reloads the previous finalized file and verifies its
root. Both the finalized and attested slots must advance before any new
block request. This can repeat some blocks from the previous round.
The candidate may change branches. The client retains validated signer
points across rounds and checks each compressed key against the new
registry. Keep the attempt log when adding new peers after exhaustion.

Verification failure publishes neither file for that round. The candidate and archive
are committed before the restart file. A late filesystem failure can
leave a partial set of outputs. For a single replay, wait for a successful
exit. For a multi-round run, use only the last completed `finality_round`
and its corresponding `finalized_state_root`. Keep the previous verified
checkpoint until then.

The [regression](../tests/range_finality.py) distinguishes finalized slot
16, attested slot 38 and advertised slot 39. It covers both sync directions
and separate native proof and data peers. See the
[Hegotá execution check](HEGOTA-1.md#signed-candidate-head).

## Fetch columns from a Beacon API

With `--require-columns SETUP`, a native libp2p or Unix socket requester
can add `--column-source https://ethereum-beacon-api.publicnode.com`.
The selected peer still supplies Status, blocks and signed envelopes.
Only sidecars come from the Beacon API. Each query names the authenticated
block root and exact indices. The requester verifies the SSZ list, block
association and KZG proofs before passing the payload to the Engine.
The buffer budget includes four bytes per SSZ list offset and may split the
64 indices over several requests. The option excludes `--column-peer`,
local archives and serving mode. The default requires an exact response.

With `--recover-columns`, a valid nonempty partial HTTP response can
trigger one request for spare indices. The entire 64-index selection must
fit in the buffer. The requester verifies the partial list and asks for
the lowest unused indices outside the selection. It checks those cells
and proofs before reconstruction. Recovered commitments must match the
block and the original selection must pass proof verification before
archival or Engine submission. An empty, malformed or unverified response
still stops sync. The requester never fetches parity from a new source.

Each spare request increments `column_requests`. A successful recovery
prints `recovered_columns SLOT ROOT count N`. The verified total counts
only the original selection, and the peak buffer includes both HTTP
responses. The [Orb regression](../tests/range_columns.py) exercises
both halves of the 128-column matrix.

## Choose a primary peer by Status

A requester can give up to seven alternative Unix sockets with repeated
`--sync-peer PATH` options alongside `--stream-socket PATH`. This works in
forward and `--by-head` mode. The requester tries the original socket first,
then each alternative in order until one returns a compatible Status and a
clean end of stream. An interrupted response, extra frame, incompatible fork,
wrong target or unavailable history can disqualify a candidate. No SSZ data
requests go to unsuccessful candidates.

The chosen socket serves the transfer unless a [proof service hands off
the first range](#select-a-target-using-signed-finality) or
[`--retry-ranges`](#retry-a-fulu-range-on-another-peer) activates a reserve. Method-specific
fallbacks below remain available. Each primary candidate must have a distinct
normalized path and must be separate from every method-specific fallback.
After selection, a failed signature, conflicting deferred finality claim,
Engine rejection or storage failure ends the run without a second negotiation.
When alternatives are configured, `status_requests` counts negotiations and
`selected_peer` gives the selected position, starting at zero for the original
socket. The caller supplies target roots directly or selects one of the
signed finality modes above.

## Additional forward block peers

For forward sync, a `--stream-socket` requester can add up to seven Unix sockets with repeated `--range-peer PATH` flags. These providers handle [BeaconBlocksByRange v2](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/altair/p2p-interface.md#beaconblocksbyrange-v2). The primary socket remains responsible for Status. Each path must differ from the primary and from the other range paths after absolute path normalization. The same socket can also supply envelopes or columns when listed for those roles. Local range directories, `--serve-fd` and `--by-head` cannot use `--range-peer`.

```sh
build/range-sync --config "$config" --stream-socket "$primary" \
  --range-peer "$history_a" --range-peer "$history_b" \
  --envelope-peer "$payloads" \
  --state-root "$anchor" --target-slot "$slot" --target-root "$head" \
  --target-state-root "$post" "$state"
```

Each slot window starts on the primary, except that only the additional sockets are tried for slots before its advertised history. A clean short reply advances the next request to the slot after the last returned block. The next provider receives the remaining interval up to the original window end. Providers rotate in command-line order, wrapping to the primary. Each eligible provider gets one attempt per starting slot. Each attempt has its own `--timeout-ms` deadline. The default allows up to four minutes of socket I/O for a single starting slot with seven additional peers.

An empty reply moves the same request to the next provider. If none supplies blocks, the search may advance over a nonterminal interval only after at least one clean empty response. If every exchange fails or the final interval stays empty, sync stops. [Missed slots](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#whats-the-effect-of-empty-slots-on-the-sync-algorithm) still count toward `--max-gap`. Empty responses leave the verified state unchanged. The next block must link to the last verified block and both trusted roots must match at the target.

The requester stages each candidate under `--max-buffered-bytes` in uncompressed SSZ. A reset, peer error, invalid frame, wrong fork context or broken sequence discards the entire attempt. After clean EOF the client checks the first parent, verifies signed transitions and follows the usual envelope, column and Engine rules. A disconnected first block, target mismatch, invalid signature, execution rejection or storage failure stops sync without retrying the block source.

With the option enabled, `range_requests` counts all forward block attempts, `range_fallbacks` counts attempts on extra sockets and `rejected_range_responses` counts discarded exchanges. Clean empty and short replies do not count as rejections.

## Additional ancestry peers

With `--by-head`, a requester can add up to seven Unix sockets using repeated `--head-peer PATH` flags. Supply the trusted starting state root, target slot, target block root and target state root independently. The primary socket still handles Status. An ancestry fallback only receives `BeaconBlocksByHead` requests unless explicitly listed for another role. Forward sync, local range directories and `--serve-fd` cannot use this option.

```sh
build/range-sync --config "$config" --stream-socket "$primary" --by-head \
  --head-peer "$history_a" --head-peer "$history_b" \
  --state-root "$anchor" --target-slot "$slot" --target-root "$head" \
  --target-state-root "$post" "$state"
```

Each block window starts on the primary socket. Every response must start at the requested root and follow parent links back through decreasing slots. On a clean short reply, the client keeps the linked prefix and asks the next peer for the remaining count starting at the oldest returned block's parent. An empty reply advances to the next peer without changing the root. An interrupted stream, protocol error or malformed response discards the entire attempt, including any complete chunks before the error. Peers rotate in command-line order, wrapping to the primary. Each gets at most one attempt per missing root. If none makes progress the sync fails.

With fallbacks enabled, each candidate response must fit within `--max-buffered-bytes` in uncompressed SSZ before the client commits it to the private ancestry file. This includes overlapping ancestors across missed slots. The history limit remains 65,536 blocks and 4 GiB. Each socket attempt has its own `--timeout-ms` deadline. With seven fallback sockets the default deadline allows up to four minutes of socket I/O for one missing root. Only after reaching the trusted anchor does the client replay forward, verify signatures and transitions and submit payloads to the Engine. A transition, target or execution failure stops sync.

The extra output line reports `head_requests` for all descending requests, `head_fallbacks` for attempts on additional sockets and `rejected_head_responses` for discarded exchanges. Clean short and empty replies do not count as rejections. Within each peer list, paths must differ from the primary and from each other after absolute path normalization. A socket can serve multiple roles if listed separately for each.

## Additional envelope peers

For forward or `--by-head` sync, a `--stream-socket` requester can add up to seven Unix sockets using repeated `--envelope-peer PATH` flags. Each additional provider receives only [ExecutionPayloadEnvelopesByRoot v1](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/p2p-interface.md#executionpayloadenvelopesbyroot-v1) requests in this role. The paths must differ from the primary and each other after absolute path normalization. Local range directories and `--serve-fd` cannot use this option.

```sh
build/range-sync --config "$config" --stream-socket "$primary" \
  --envelope-peer "$payloads_a" --envelope-peer "$payloads_b" \
  --state-root "$anchor" --target-slot "$slot" --target-root "$head" \
  --target-state-root "$post" "$state"
```

The client needs the signed envelope of each parent selected by its child, including a selected pending checkpoint bid. It skips abandoned bids and requires the terminal envelope. Forward sync first asks the primary for [canonical envelopes by range](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/p2p-interface.md#executionpayloadenvelopesbyrange-v1) when the selected parents fit a range request. Descending sync uses roots throughout.

With additional providers, the requester groups the remaining block roots into batches of at most `MAX_REQUEST_PAYLOADS`. Each batch starts on the primary, then tries each additional socket once in command-line order. A clean reply can contain any subset of the requested roots. The next peer receives only the missing roots. A timeout, interrupted stream, peer error, malformed chunk, wrong fork context, repeated root or mismatched slot discards the entire attempt. Every decoded chunk must fit the remaining `--max-buffered-bytes` allowance alongside queued blocks, envelopes and the current reply. If any root remains missing after the last provider, sync fails. Without extra providers the requester keeps retrying a clean short reply on the primary while it makes progress.

Each exchange has its own `--timeout-ms` deadline. At the default timeout, seven additional sockets allow up to four minutes of socket I/O per by-root batch, plus any preceding range request. The retry loop ends before signed replay. An invalid builder signature, a bid mismatch, a failed transition, an Engine rejection or a storage failure stops sync. Existing column and target root checks still apply.

With this option, `envelope_requests` counts all by-range and by-root attempts, `envelope_fallbacks` counts those on extra sockets and `rejected_envelope_responses` counts discarded attempts. Clean short or empty replies do not count as rejections.

## Require data columns

For a Fulu or later starting checkpoint on a 128-column network, use `--require-columns SETUP` with the KZG trusted setup file. The requester retrieves 64 columns for each new Fulu block with blob commitments. The default indices are 0 through 63. From Gloas onward, the same requirement applies to each selected signed envelope whose bid commits to blobs. This includes a pending anchor envelope selected by the first child and the terminal envelope. Skipped bids and blob-free payloads need no column requests. The check works with forward sync and `--by-head`, independently of Engine validation.

| Mode | Flags to enable columns | Inputs |
| --- | --- | --- |
| Local replay | `--archive-columns DIR --require-columns SETUP` | Starting state and one or more source ranges |
| Separate responder | `--serve-fd FD --archive-columns DIR --require-columns SETUP` | Starting state and source ranges |
| Separate requester | `--stream-socket PATH --require-columns SETUP` and optional `--column-peer PATH` flags | Starting state only |

With local ranges the two column flags must appear together. The responder uses the setup to verify the supplied lists before serving. It can also collect light client updates when the selected fork supports them. A socket requester cannot set `--archive-columns`. Omitting the column flags retains ordinary block and envelope sync.

For a larger local archive, set `--archive-column-bytes N` alongside
`--archive-columns`. The default is 67,108,864 bytes and the maximum is
536,870,912. This controls retained sidecar bytes across the entire
archive. Leave room for the other data structures and verification work.
The per-file and requester limits stay unchanged.

Point `--archive-columns` at a single directory of [uncompressed SSZ lists](COLUMN-RESPONDER.md#loading-an-archive). Use unpadded decimal names such as `7813.ssz` and `7814.ssz`. Each list contains sidecars for one slot. A missing file leaves that slot unavailable. A malformed list or failed proof prevents the peer from opening the branch. Keep `--out` and `--archive-dir` outside the source ranges and column directory.

The [requester](RANGE-SYNC.md#column-verification) checks the exact index set, slot, block root and KZG proofs. By default, one peer must supply every requested column. Retrieving these cells does not establish network-wide availability or advertise PeerDAS custody.

On success the CLI reports `verified_columns` and `column_requests`. A smaller `--max-buffered-bytes` can split a 64-index request into several requests. Leave space for at least one sidecar in addition to the queued blocks and envelopes. With `--archive-dir DEST`, verified batches are staged in index order and published as canonical 64-column lists at `DEST/ranges/<range>/columns/SLOT.ssz`, including the anchor slot when its blob-bearing envelope was required. To serve a saved range, pass its `columns` directory explicitly as the source.

### Fill gaps in by-root column responses

With native peers, `--column-indices custody` and `--require-columns`,
add `--retry-columns` to request missing indices from other signed
custodians. A clean short reply contributes only columns that pass the
slot, root, index and KZG checks. If the first group falls short, the
requester negotiates Status with another reserved peer advertising at
least one missing index. It keeps the block provider and original 64
indices. Later blocks can reuse that additional session.

If the sole custodian disconnects before any response bytes arrive,
the requester can instead move the whole session to a fresh peer.
The replacement must pass Status, cover the original history and
advertise all 64 selected indices. It receives the same by-root request
and serves subsequent requests. This path never retains part of a
broken stream or replaces a group of cooperating custodians.

For a caller-supplied target, the same option permits one retry if
the sole custodian disconnects before sending any bytes of the first
block reply. The replacement must cover the selected indices and the
original history. It receives the identical block request after Status.
No retry takes place after a partial reply or on a later block request.
The summary reports these attempts as `range_requests`, `range_fallbacks`
and `rejected_range_responses`, separately from the column counters.
The [native loopback cases](../tests/range_fulu_columns.py) exercise
Goodbye and stream reset before the first response on Yamux and Mplex.
After a partial response the standby receives no request.

The `column_fallbacks` counter counts requests to these extra peers.
Truncated data, malformed replies, failed proofs and exhausted coverage
still stop the replay. This option also works for Gloas and later
envelopes. It cannot be combined with `--column-range-slots`.

### Fetch Fulu columns by range

Use `--column-range-slots N` with `--require-columns SETUP` on a forward
Req/Resp requester. The value is a maximum slot span from 1 through 128.
Both checkpoints must be Fulu. Each window starts at the first remaining
blob-bearing block and ends within the current block response. Skipped
slots and blocks without blobs count toward the span. A smaller buffer
shortens the window. There must be room for all 64 columns of one block
alongside the buffered blocks.

This option works with fixed indices and signed ENR custody selection.
Each participating custodian receives its own disjoint index list for
the window. The client waits for clean EOF and checks each set against
the corresponding signed block during replay. Any missing set fails the
range. There is no automatic by-root retry. This mode excludes
`--by-head`, `--column-peer` and `--column-source`.

### Retry a Fulu range on another peer

For a successful `--retry-ranges` replay, each `range_provider` line
shows the candidate index, signed blocks and verified column sidecars
supplied by that peer. Native requests also include its peer ID. A
replacement may supply just the columns for blocks downloaded earlier.
Counts exclude every discarded response, including complete rows from a
window that had to be retried. The totals must match the replay before
the client publishes a checkpoint. The `selected_peer` field gives the
last active peer.

Use `--retry-ranges` with `--column-range-slots N` and at least two
candidate data peers. Select them using native ENRs, a peer cache or the
primary Unix socket and `--sync-peer`. This replaces the default one-time
first-block handoff. A dedicated proof peer does not count as a data peer.
Do not combine this option with `--range-peer`.

Before replay, the client negotiates Status with additional candidates in
order. Every data provider must retain history back to the first requested
slot. When the first choice has pruned that slot, the next candidate gets
the original request. Dedicated proof peers need no block history.
With `--column-indices custody`, a single reserve's signed record must cover **all 64
selected indices** even if the initial group split them among several
peers. This extra negotiation can increase startup latency. If no reserve
qualifies, the original peers can still complete the run.

Add `--defer-reserves` to wait until a transfer fails before opening a
connection to a spare. A successful run with one full custodian then
requires just one Status, even with eight candidates. This avoids leaving
standby connections idle during replay. Recovery incurs the cost of
negotiating a fresh connection. The replacement must still meet the
original history floor, the same custody selection and every finality
check. The client advertises the initial checkpoint even when a column
request fails during a block transition. It checks the new Status against
the locally available history and rejects a previously checkable epoch
that has since fallen outside the retained history.

When one primary covers 64 indices, the client preserves every standby
that could serve the original selection alone. For deferred retries it
then counts all other standbys per index and maximizes the backup count
of the least covered index. Equal counts favor lower indices. For example,
a peer advertising 96 columns may miss one of the first 64 but cover all
64 of a different selection. The client uses signed custody records and
opens no additional connections to make this choice.

When retrying, the client tries single reserves first.
If none can take over, it prefers healthy sessions in the current group,
then considers earlier sessions whose accepted Status covers the original
history floor. Following [Lighthouse's treatment of failed column providers](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/network/src/sync/range_data_column_batch_request.rs#L104-L116),
the client retires only the session that failed. It checks whether the
remaining sessions and unused data peers together advertise the original
64 indices. This includes
undialed peers skipped during initial selection because their indices
were already covered by the provider that just failed. If coverage is
possible, it negotiates Status only with new peers that can fill a gap.
The first member supplies blocks and all members split the selected
indices in order of acceptance. For example, when a secondary custodian
disconnects after one slot, the primary sends its partition again for
the entire window and a standby can supply just the missing indices.
Even if a single reserve took over and then failed, the original healthy
primary can still contribute without a second Status exchange.

Use `--peer-limit 12` to allow a larger automatic selection. The count
can be 2 through 64 including any dedicated proof peers. Leave at least
two places for data. This option requires `--peer-cache` without pinned
IDs, `--peer-attempt-log`, `--column-indices custody`, `--retry-ranges`
and `--defer-reserves`. Each proof batch in each round selects up to
the entire limit. Without `--reserve-on-dial` the whole selection goes
into the log even when only one provider receives data requests.
Larger pools use more identities and can incur more stream timeouts.
Explicit ENR and ID lists retain the eight-peer limit.

On a failed block stream or an incomplete column window, the client
discards the entire affected response, including any rows from other
custodians in that window. It keeps the fixed selection and normally
retries the same interval. That peer or group becomes the source for all
subsequent blocks and columns. No failed provider is retried. The signed
target, accepted Status claims and already applied blocks remain fixed.
A clean stream that starts with a block whose parent differs from the
local head also triggers a retry. For example, a peer can omit the first
block and return only its child. The requester discards the suffix and
asks a standby for the same interval. A conflicting target remains fatal.
An empty block response before the target can still represent missed slots.
Until a child links to the local head, these gaps are provisional. If a
later block request fails, the replacement starts at the first unchecked
slot, including any preceding empty pages. An empty page reaching the gap
limit triggers an immediate switch. The client never rewinds a checked
block or skips a required parent on the strength of an empty reply.
Proof, replay, KZG, storage and Engine failures remain fatal.

`selected_peer` and `libp2p_peer` identify the last selected data source.
`custody_providers` counts the current assignment. `range_fallbacks` and
`column_fallbacks` count switches on block and column requests respectively.
In either retry mode, stderr reports each rejected exchange with a
zero-based `rejected_peer` index, protocol ID, requested start and count
and a reason. Status uses zero for both range fields. A failure fetching
partial rows identifies the custodian that served those rows. A rejected
attempt cannot contribute any row to the replacement response.

### Select column indices

Use `--require-columns SETUP --column-indices custody` with native libp2p
peers to derive assignments from their signed discovery records. The client
uses the custody group count and node ID to compute each peer's columns.
If the combined set covers fewer than 64 indices it fails before dialing.
Otherwise it checks Status on the block peer and, as needed, on additional
peers until the union covers at least 64 indices. A dedicated proof peer
does not count toward coverage.

Normally the client selects the lowest 64 indices in the verified peers'
union. With `--defer-reserves` and a single initial provider, it also
checks which columns smaller standby peers advertise. If those peers
jointly cover 64 of the provider's indices, the client can choose the
lowest 64 in that intersection. The choice must preserve every standby
that could have served the original 64 on its own. No extra connection
is opened for this calculation. The selection stays fixed across retries.

Each peer receives requests only for missing indices it advertises. An
incomplete response can contribute verified columns after clean EOF.
An interrupted stream, a bad proof or an incomplete combined set stops
sync. The `custody_indices` output lets an offline replay select the
same columns. `custody_providers` counts the negotiated data providers.

This option applies to native peers without an HTTP column source.
When given a specific `--peer-enr` or `--peer-id`, the requester can
derive indices from an Izar record with an obsolete zero `syncnets`
field. [Automatic selection](ENR.md) still excludes such records.
Automatic cache selection filters the signed directory before applying
the peer limit. If the highest-ranked data peers together cover 64
indices, their order stays unchanged. Otherwise the requester considers
all eligible data peers and repeatedly chooses the peer adding the most
uncovered indices. Ties keep the previous ranking. Unused candidates
fill spare places in that same order. This greedy search may miss a
combination that fits a tight limit. If it cannot assemble 64 indices,
it stops before appending any IDs to the attempt log. A larger
`--peer-limit` can admit more providers for deferred retries.

Only the chosen peers receive requests. A Status fallback or first-block handoff recomputes
the assignment. Each participant's finality claims remain subject to
replay. A custody advertisement cannot establish availability.
See the [public Orb run](ORBIT.md#native-continuation-from-14784).

Use `--column-indices LIST` with `--require-columns SETUP` to choose any 64 distinct indices from 0 through 127. This works with local ranges and `--stream-socket`. The option is unavailable on a `--serve-fd` listener. Supply comma-separated unsigned decimal integers without whitespace, signs or leading zeros. The command accepts any order and sorts the selection before requesting or saving sidecars.

For example, to fetch the 64 parity columns, use

```sh
indices=$(python3 -c 'print(",".join(map(str, range(64, 128))))')
build/range-sync --config "$config" --stream-socket "$primary" \
  --require-columns .deps/c-kzg/src/trusted_setup.txt --column-indices "$indices" \
  --state-root "$anchor" --target-slot "$slot" --target-root "$head" \
  --target-state-root "$post" "$state"
```

Each [DataColumnSidecarsByRoot request](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#datacolumnsidecarsbyroot-v1) names the authenticated block and the exact indices in the current batch. The requester can combine systematic and parity columns. It verifies every proof and rejects an unrequested index even if its proof is valid. Additional peers receive only the missing indices. An archive stores just the selected 64 sidecars in ascending index order. To reuse that archive as the only source, request the same selection. This verifies the supplied columns and makes no network-wide availability claim.

For C++ callers, `parse_column_indices` in [column_selection.hpp](../include/cl/column_selection.hpp) returns a sorted `ColumnSelection`. Set `RangeSyncOptions::column_indices` to that value or pass a strictly increasing array directly. Leaving it unset preserves the default.

### Fulu range check

The [signed range test](../tests/range_fulu_columns.py) starts from the minimal PeerDAS anchor. It verifies two signed blocks and 128 columns in both sync directions, compares the post-state, manifest and saved sidecars byte for byte and forces eight batches with room for 17 sidecars per batch. It covers the default, parity and mixed selections. The fallback tests split the replies across peers and verify full retries after a wrong proposer signature or a changed cell proof. With no valid replacement the previous checkpoint stays intact.

```sh
make -j6 build/beacon build/range-sync build/range-sync-test
build/range-sync-test --fulu-handoff ../eth-cl-refs/vectors/tests .deps/c-kzg/src/trusted_setup.txt
python3 -B tests/range_fulu_columns.py build --vectors ../eth-cl-refs/vectors/tests
```

Add `--native-libp2p build/libp2p-native` for the [Go transport](LIBP2P.md#checked-replays)
test. Two loopback nodes advertise complementary custody sets. The second
returns only the first row. The requester skips a third node advertising
four groups and retries the entire selection on a fourth with full custody.
The test checks the request bytes, order, connections and saved sidecars.
It passed over Yamux and Mplex on GCP. Unix stream tests also cover a
second switch after replay has begun, malformed tails and exhaustion.

### Additional column peers

A separate requester can add up to seven Unix sockets with repeated `--column-peer PATH` flags. These require both `--stream-socket` and `--require-columns` and cannot be used with local ranges or `--serve-fd`. The primary and column socket paths must be distinct after converting them to absolute paths and normalizing `.` and `..` components. The comparison leaves symlinks unresolved.

For example, with the socket paths, starting state and trusted roots supplied through shell variables, a requester can use two fallback sockets.

```sh
build/range-sync --config "$config" --stream-socket "$primary" \
  --require-columns .deps/c-kzg/src/trusted_setup.txt \
  --column-peer "$columns_a" --column-peer "$columns_b" \
  --state-root "$anchor" --target-slot "$slot" --target-root "$head" \
  --target-state-root "$post" "$state"
```

Each batch starts at the primary socket. If columns are missing, the requester tries the additional sockets in command-line order, asking only for the remaining indices through `DataColumnSidecarsByRoot`. The column list does not affect Status, block or envelope routing. Valid partial replies contribute their verified columns. An invalid or interrupted stream contributes nothing. Sync fails if the batch remains incomplete after all peers have been tried.

Each socket gets at most one request per batch. All sockets use the same network payload limit. With seven fallbacks this allows eight sequential exchanges per batch, each with its own `--timeout-ms` deadline. At the default 30 seconds per exchange the socket I/O budget can reach four minutes per batch. More batches increase the total budget.

With fallbacks configured, a successful run adds a separate `column_fallbacks N rejected_column_responses M` line. The first counter records request attempts on additional sockets. The second counts invalid replies, peer errors and transport failures across all sockets. Valid short and empty replies do not count as rejections. The existing `column_requests` count includes primary and fallback attempts.

## Transport and limits

By default each method gets a fresh `AF_UNIX`, `SOCK_STREAM` pair. The requester pipelines the version and method name. The peer independently selects the method from the supported archive, Status and control methods. Each side checks the multistream-select version and varint lengths. Tokens are capped at 1,024 bytes including the newline. The responder answers unsupported offers with `na` for up to 32 attempts. The requester sends SSZ-snappy bytes and half-closes its write side. The responder streams ordinary req/resp chunks and closes its endpoint. Reads handle fragmentation and coalescing using the response code, fork context, varint and Snappy frame lengths. The codec validates the decoded payload and its request association.

The two endpoints use nonblocking I/O and share an absolute per-exchange deadline. `--timeout-ms` defaults to 30000 and accepts 1 through 300000. This bounds socket I/O. Archive opening, local verification and Engine calls have separate lifetimes. Response buffers are bounded by the network payload limit plus framing overhead. Use `--slots-per-request`, `--max-buffered-bytes` and `--max-gap` to tune the client limits.

Framed requests are capped at 64 KiB except for `DataColumnSidecarsByRoot`. That method allows up to `MAX_REQUEST_BLOCKS_DENEB` identifiers, each containing up to `NUMBER_OF_COLUMNS` indices. With 128 of each, the maximum is 136,192 SSZ bytes, or 158,932 bytes including the Snappy expansion allowance and size prefix. The network payload limit still applies to the uncompressed request.

After negotiation, the listener returns one [`InvalidRequest` chunk](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#L1381-L1393) for a malformed frame, truncated or trailing bytes, or an invalid request body. It sends code 1 and a zero-length error message without a fork digest. A valid range with no matching objects can still end without any chunks. Transport failures, incompatible peer status and local archive errors remain separate.

## Local peer metadata and liveness

The listener handles these methods with or without light client collection. After negotiation the requester must close its write side, including for a request with no body. Replies use one SSZ-snappy chunk without a fork digest. The stream deadline and 64 KiB request limit apply. Malformed control requests receive `InvalidRequest` when the stream remains writable.

| Method under `/eth2/beacon_chain/req/` | Request | Local response |
| --- | --- | --- |
| `ping/1/ssz_snappy` | Remote sequence as uint64 | Local metadata sequence 0 |
| `metadata/2/ssz_snappy` | No bytes | Sequence 0, zero attestation and sync subnet bitfields |
| `metadata/3/ssz_snappy` | No bytes | Same fields followed by a custody group count of 0 |
| `goodbye/1/ssz_snappy` | Reason as uint64 | Acknowledgement 0, then stream closure |

The [Phase 0 protocol](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#ping-v1) starts the metadata sequence at zero. This archive has fixed settings, so its sequence stays at zero. The [Altair fields](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/altair/p2p-interface.md#metadata) reflect the absence of gossip subscriptions. The archive has no PeerDAS custody. [Fulu peers](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#metadata) may reject its count below `CUSTODY_REQUIREMENT`. The responder offers only the v2 and v3 layouts. It declines [Izar v4](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/p2p-interface.md#metadata), which would require advertising attestation subnet 0.

[Goodbye](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#goodbye-v1) uses a single uint64 reply following [Lodestar's zero acknowledgement](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/packages/beacon-node/src/network/reqresp/ReqRespBeaconNode.ts#L347-L356). Each Unix stream represents one request. Goodbye leaves the listener running and has no effect on other streams.

## Historical Status exchange

The requester uses [Status v2](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/fulu/p2p-interface.md#status-v2) from Fulu onward and Status v1 on earlier forks. By default, the target slot supplies the clock and the peer must advertise the exact target slot and block root. The requester compares finalized checkpoints it knows before fetching blocks. For an exact tip it also requires the finality in the replayed target state to match the peer's claim before publication.

For a prefix of a longer archive, pass `--current-slot N` to the `--stream-socket` requester. Supply the absolute slot from your trusted clock. A peer may advertise a later head up to that slot. Both peers must agree on the fork digest at negotiation. The requester still decodes each historical object with its own fork and verifies the target's independent block and state roots. The archive advertises its first signed block after the anchor as the earliest available slot. A peer whose advertised history starts after the target cannot serve this request.

For example, a peer at Orb slot 192 can supply a replay from the slot 130 post-state through slot 135. Use `--target-slot 135 --current-slot 192` with the independently trusted roots for 135. The [test](../tests/range_peer.py) checks both range and descending head requests, two missing blocks and the skipped payload at slot 133. The [fork transition test](../tests/range_light.py) requests a Fulu checkpoint at slot 15 from a Gloas peer at slot 39, then syncs through the activation to slot 20.

The C++ API enables this check when `RangeSyncOptions::current_slot` is set, even if `check_status` is false. The clock is exact. Both endpoints reject future heads and finalized epochs that have yet to age through two epoch transitions. For an advanced peer, the requester checks the advertised finalized root against available anchor history and replayed epoch boundaries. A later checkpoint outside the replay gives no evidence of local finality. Only the replay determines local checkpoints and execution labels.

Pass `--current-slot N` to a `--serve-fd` listener to use the [negotiation clock](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/phase0/p2p-interface.md#status-v1) for the digest, request limits and head ancestry retention. The clock must be at least the archived head slot. A Fulu archive ending at slot 15 can therefore negotiate at Gloas slot 39 and still return Fulu blocks. Its advertised head and finalized checkpoint remain those of the checked archive.

By default the forward search skips ranges wholly before the primary peer's advertised history. With [additional forward block peers](#additional-forward-block-peers), the requester searches those earlier slots on the extra sockets. In both cases the gap bound counts every slot from the verified anchor. The first returned block must link to that anchor. If a child selects an earlier pending bid, the requester still needs its signed envelope and can request it by root.

## Execution validation

Supply `--execution-endpoint URL` and `--execution-jwt-secret FILE` together to submit payloads. An explicit `--bogota-time SEC` requires the Bogota API at and after that timestamp. There is no retry with an older method on rejection. Omitting the activation uses the same network and capability checks as `beacon`.

Add `--update-forkchoice` to update execution labels after the checked sync. A verified terminal ePBS envelope can enter the execution database while its canonical inclusion remains undecided. The latest confirmed execution head requires a checked child. Engine, archive and checkpoint persistence have separate crash boundaries.

## Orb integration

Use a cached Orb prefix and a compatible `eth-cpp` executable. The test creates a temporary archive, loopback Engine endpoint, JWT file and disposable execution database.

```sh
python3 -B tests/range_engine.py build/beacon build/range-sync build/eth-cpp-orb-local \
  --cache ../eth-cl-refs/orb-devnet-1 --jobs 3
```

The test checks rejected arguments and a mismatched target, verifies the slot-192 checkpoint and all 177 blocks and 176 envelopes, restarts the execution client, then compares canonical execution blocks 1 through 175 against their expected commitments. The terminal payload at height 176 awaits a child. Safe and finalized are both height 117. The runner prints whether the disposable client advertised Bogota V6 or used the original Amsterdam V5 test profile.

### Check columns on the Orb capture

Use the [extended public capture](COLUMN-SYNC.md#public-orb-check) with both parent files and the Orb configuration at `cl/config.yaml` under `--cache`. This [offline test](../tests/range_columns.py) needs no execution client. For the direct local streams, run

```sh
python3 -B tests/range_columns.py build/beacon build/range-sync \
  --cache ../eth-cl-refs/orb-devnet-1 --columns build/columns-7814 \
  --setup .deps/c-kzg/src/trusted_setup.txt
```

Add `--libp2p build/libp2p-peer` to the Python command to exercise the [Go bridge](#independent-libp2p-transport-check). The [Orb runner](ORB-TESTS.md) exposes the same test as `--only range_columns`. At slots 7813 and 7814 the client verifies 64 columns for each of the seven-blob parent and eight-blob child. With the default selection, one provider and the default budget, each sync reports `verified_columns 128 column_requests 2`. The constrained run uses eight column requests and produces the same checkpoint. The socket test also requests parity columns from an additional provider for both the pending parent and the terminal bid.

The bridge test checks four 64-index request hashes across forward and by-head runs through loopback TCP, Noise and Yamux. The peer advertises slot 7814 as its earliest block. Both paths request the pending envelope at 7813 and the terminal envelope at 7814 together by root. The test checks the ordered envelope request hash and exactly five streams in each direction with the default budget. The Go hosts provide the transport. The test uses a fixed historical branch without public peer discovery, gossip or live fork choice.

## Separate requester and responder

Pass `--stream-socket PATH` to the requester and omit the archive ranges. Each request opens a new Unix connection to the selected endpoint, starting with the multistream-select handshake. The primary handles every request by default. Separate peer lists can supply [forward blocks](#additional-forward-block-peers), [ancestry](#additional-ancestry-peers), [envelopes](#additional-envelope-peers) and [columns](#additional-column-peers). The requester still needs a trusted starting state and independent target roots. It never reads the remote archive directory.

A separate `range-sync` process can serve that endpoint. Supply `--serve-fd FD` with an inherited blocking Unix listener, `--state-root`, `--target-root`, the checkpoint and the branch ranges. It opens the archive once and handles one exchange at a time. The supervisor owns the socket path and process lifetime. Use a private directory because this interface grants read access to verified archive data. The [integration harness](../tests/range_peer.py) shows both commands and file descriptor handling. Add `--separate` to the Orb integration command to exercise this setup.

## Historical light client and descending block requests

Add `--archive-light` to the `--serve-fd` command to collect [verified light client data](LIGHT-REQ.md) during the same archive replay. For the 39-slot example, a supervisor that passes a listening Unix socket as file descriptor 3 can run

```sh
build/range-sync --serve-fd 3 --archive-light --config "$data/config.yaml" \
  --state-root 0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778 \
  --target-root 0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e \
  "$data/states/start.ssz" build/gloas-archive/ranges/*
```

The server then negotiates v1 bootstrap, updates by range, finality and optimistic requests in addition to its ordinary methods. Without the flag, the server answers those offers with `na` and allows another offer on the same stream. The option adds startup verification and retains the selected proofs and updates in memory. It requires an Altair through Heze terminal block. Izar has no sync committees. Both requester modes reject this option.

Both server modes negotiate `/eth2/beacon_chain/req/beacon_blocks_by_head/1/ssz_snappy`. Send the selected block root and a positive little-endian uint64 count in a framed SSZ request. The responder starts with the named block and follows parent links toward the archive anchor, skipping missed slots. It stops at the requested count, the retention limit or the last available signed block. Unknown roots return no chunks.

The [local integration test](../tests/range_light.py) uses Python's standard library to check negotiation, a Lodestar Ping fixture, both metadata layouts, Goodbye, malformed requests, frame lengths, CRC32C, fork digests, upstream SSZ and ordinary range sync with and without light collection. Its Gloas sockets also check exact forward intervals, missing envelope root subsets, interrupted streams, byte limits and invalid proposer and builder signatures. The optional Orb cache adds rejection of light collection on Izar and both sync directions across missed slots 131 and 132. Forward sync distinguishes a clean empty reply from an interval where every provider returns an error. Three sockets supply the selected envelopes at 130, 134 and 135. The test checks the saved checkpoint and archive, including the skipped bid at 133.

```sh
make -j4 build/beacon build/range-sync build/light
python3 -B tests/range_light.py build ../eth-cl-refs/devnet \
  ../eth-cl-refs/vectors/tests/minimal --cache ../eth-cl-refs/orb-devnet-1
```

The [stream requester](LIGHT-REQ.md#sync-over-negotiated-streams) checks both heads against full replay. On the Fulu to Gloas branch it verifies a Fulu attestation signed at the fork and reaches finalized slot 16 and optimistic slot 38 at slot 39. The Fulu fixture reaches slots 72 and 88 at slot 89. To check the four negotiated protocol IDs, SHA-256 hashes of the request bodies and identical heads over TCP, Noise and Yamux, build the bridge below and append `--libp2p build/libp2p-peer` to the Python command.

To exercise automatic directory selection, build `build/beacon-peers` and
`build/libp2p-native` and append `--native-libp2p build/libp2p-native` to
the Python command. The loopback test uses a Gloas clock at slot 39 to
fetch a Fulu checkpoint at slot 15. It checks the chosen identity, compares
the resulting state byte for byte with the Unix replay and exercises
explicit pinning, fork mismatch, address policy and a truncated cache.

## Independent libp2p transport check

The optional [Go test](../tests/libp2p_peer.go) builds against the dependency graph in the pinned Prysm checkout. It uses go-libp2p v0.55.0 and go-multistream v0.6.1. Build it with a Go toolchain compatible with that checkout. Only the test needs Go.

```sh
make build/libp2p-peer PRYSM=../eth-cl-refs/prysm
python3 -B tests/range_engine.py build/beacon build/range-sync build/eth-cpp-orb-local \
  --cache ../eth-cl-refs/orb-devnet-1 --libp2p build/libp2p-peer
```

Two test hosts with temporary identities connect over loopback TCP, Noise and Yamux. The requester sends its negotiation directly into a raw stream. The remote Go host selects the Ethereum protocol, then independently negotiates it with the C++ responder. The hosts copy request and response bytes without decoding consensus messages. The harness checks 28 exchanges, beginning with Status v2 and continuing with block ranges and payload envelopes by range and root. It verifies the resulting state and the execution client's persisted chain. It also checks unknown methods, fallback, malformed greetings, delimiters, token lengths and truncated inputs.

### Verify reverse sync through libp2p

Run the same harness with `--by-head` to exercise descending block requests against the cached Orb prefix. Rebuild the Go test peer so it advertises the head protocol.

```sh
make -j4 build/beacon build/range-sync build/libp2p-peer
python3 -B tests/range_engine.py build/beacon build/range-sync build/eth-cpp-orb-local \
  --cache ../eth-cl-refs/orb-devnet-1 --libp2p build/libp2p-peer --by-head
```

With a window of 16 blocks the harness checks 25 streams. Status v2 comes first, followed by 12 descending block requests and 12 payload envelope requests by root during forward replay. The archive-facing Go host hashes each framed request after protocol negotiation. The Python test reconstructs the expected frames independently from the signed parent links, the trusted head and the known payload slots. It checks every hash and the order of the requests, including omission of the skipped bid at slot 133 and retrieval of the terminal envelope. Both download modes check the same final state, archived bytes and canonical execution chain after restarting a disposable `eth-cpp` database.

Use `--resume-130` in place of `--by-head` to start the receiver from slot 130 while the sender serves the full archive. This option selects separate peers and reverse sync. The harness first replays 120 signed blocks into the disposable execution database and saves the checkpoint.

The first transfer stops at 135 while the peer advertises 192. The three requests are Status v2, one descending block batch and the envelopes at 130, 134 and 135 by root. The receiver verifies the post-state at 135. Its execution head advances through 134, with 135 pending. The safe and finalized execution hashes must still match the local epoch 2 checkpoint even though the peer reports epoch 4.

The next transfer starts again at 130 and reaches 192. Four descending batches and four envelope batches follow Status, giving nine more streams. The receiver verifies 57 blocks and 57 envelopes, including the recovered envelope at slot 130. After restarting the execution client, the test checks all 175 canonical payloads and the safe and finalized labels at height 117.
