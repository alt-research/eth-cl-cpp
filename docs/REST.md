# Local Beacon API for a verified checkpoint

The [Beacon API inventory](BEACON-API-COVERAGE.md) lists route coverage against the pinned OpenAPI definitions. The [cross-client tests](UPSTREAM-REST.md) check actual responses on public fixtures.

`beacon-rest` serves an immutable view of one SSZ checkpoint on IPv4 loopback. It validates the state schema, fork, internal constraints and expected hash tree root before listening. Obtain the root independently from a trusted source. The server has no peer network or validator credentials. In follow mode it can ask a [local execution client](REST-ENGINE.md) to validate payloads. Other users on the same machine can read the snapshot. The checkpoint stays fixed by default.

```sh
make -j6 build/beacon-rest
build/beacon-rest --config config.yaml --state-root "$TRUSTED_ROOT" \
    --block signed-block.ssz --port 5052 state.ssz
```

Omit `--config` for mainnet. Pass `--port 0` to have the OS pick an available port. The program prints the listening URL. Stop it with Ctrl+C. The optional `--block` must be the signed block at the checkpoint's nonzero slot. The server checks the block root, state root and proposer signature. Without a signed block or a verified archive, the checkpoint can still serve its latest block root.

```sh
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/states/head/root
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/headers/head
curl -fsS -H 'Accept: application/octet-stream' \
    http://127.0.0.1:5052/eth/v2/debug/beacon/states/head -o snapshot.ssz
```

## Follow finalized checkpoints

To keep the listener running while new states are verified, provide one Beacon API source and an independently trusted starting state. The follower needs block lookups by root and, from Gloas onward, signed execution payload envelopes. The column flags below also require a Fulu or later starting state, 128 columns and a provider with the debug sidecar endpoint.

```sh
build/beacon-rest --config config.yaml --state-root "$TRUSTED_ROOT" --port 5052 \
  --follow-source "$BEACON" --poll-seconds 12 --prefetch-ancestry 4 \
  --prefetch-envelopes 4 --require-columns .deps/c-kzg/src/trusted_setup.txt \
  --prefetch-columns 4 state.ssz
```

By default the source selects a finalized, canonical, non-optimistic header. The C++ follower resolves its ancestry, verifies signed transitions, checks selected envelopes and compares both target roots. If requested, it verifies 64 data columns per blob-bearing Fulu block or delivered later bid. With `--require-columns`, pass [`--column-indices LIST`](COLUMN-SYNC.md#check-columns-during-follow) to override the default indices 0 through 63. It then constructs a new view from the local post-state and signed tip. A request retains its original view through the last socket write. Separate requests can observe different checkpoints. Pin by root for related reads and handle a 404 if the view has moved on.

The default poll interval is 12 seconds, with a range of 1 through 3600. The [ancestry window](ORB-SIBLINGS.md#parallel-ancestry-requests) accepts 1 through 8. The envelope and column windows each accept 1 through 4. All default to 1. A failed replay retains the old view and restarts from its verified bytes after one interval. Behind or unchanged headers cannot roll back the published view. The listener keeps this state in memory. A restart uses the supplied anchor. Static archive flags cannot be combined with follow mode.

Add [`--verify-finality`](SIGNED-FINALITY.md) to require a signed sync committee proof before each advance. The proof supplies the target header and both roots. Pass `--finality-source URL` alongside that flag to obtain the proof from a separate provider. Failed proofs retain the previous view. The follower never falls back to trusting a header after a proof failure.

The server does not collect gossip or sign duties. Post-Merge data remains execution-optimistic by default. [Engine validation](REST-ENGINE.md) checks new payloads before publication and leaves the execution client’s canonical head unchanged. An upstream outage can leave the served checkpoint behind the network. Monitor the head slot and sync distance. The [loopback regression](../tests/rest_follow.py) covers simultaneous readers, invalid signatures and KZG proofs, a wrong post-state root, optimistic responses and stale targets.

Add [alternate Beacon APIs](FOLLOW-PEERS.md) with `--fallback-source URL` to retry requests for a specific root. An alternate cannot change the finalized target. The [paired Orb test](REST-ENGINE.md#signed-orb-replay-with-eth-cpp) checks publication after recovering missing data with execution validation enabled.

After the head advances, request its [signed envelope, data columns and blobs](REST-FOLLOW-DATA.md). A late delivery can fill in a pending envelope at the same head without a second head event.

## Follow events

With `--follow-source`, the [Beacon event stream](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/eventstream/index.yaml) publishes local checkpoint changes. Subscribe with GET and a nonempty list of distinct topics. Repeated `topics` parameters and a comma-separated list are both accepted.

```sh
curl -N -H 'Accept: text/event-stream' \
  'http://127.0.0.1:5052/eth/v1/events?topics=head_v2&topics=finalized_checkpoint'
```

* `head` is the legacy event for a newly published signed tip. Each event gives the slot, block and state roots, epoch transition since the previous published head, previous and current duty dependent roots and local execution optimism. A multi-block poll publishes only its verified terminal head. Missing duty anchors suppress this event.
* `head_v2` wraps the head data with its fork version. The same two roots appear as `current_epoch_dependent_root` and `next_epoch_dependent_root`. The [local payload view](REST-FOLLOW-DATA.md) reports `full` before Gloas. From Gloas onward a pending envelope gives `empty`, and a locally verified envelope gives `full`. Late completion can emit a second `head_v2` at the same root with `epoch_transition` false. Execution optimism is a separate field. The follower cannot determine which bid a future child will select.
* `finalized_checkpoint` follows an increase in the finalized epoch in the locally replayed consensus state. It reports the epoch, block root, that block's post-state root and local execution optimism. For a missed boundary slot the server walks the authenticated block-root history to the actual block and reads its corresponding state root. It omits the event when history is insufficient or a Bellatrix block's Merge status is unknown. An upstream `finalized` header by itself never produces a finality event.

The stream begins with a comment and reports future changes only. Simultaneous updates arrive in the order `head`, `head_v2`, `finalized_checkpoint`. It skips failed updates, unchanged data and stale headers. Reorg and gossip topics are unavailable. Invalid or duplicate topics return 400. A static checkpoint or a full stream pool returns 503. HEAD and POST return 405. An incompatible `Accept` header returns 406.

Eight streams share one dispatcher and eight recent publications. A stream retains no checkpoint bytes. The server sends a comment every ten seconds and closes each stream after five minutes, on excess lag or when a frame would block. Reconnect and query the latest checkpoint after a disconnect. There are no event IDs, resume tokens or historical playback. The [loopback event test](../tests/rest_events.py) uses signed Fulu and Gloas data.

On [Orb slots 10,304 to 10,336](results/orb-events-10336.jsonl), the follower checked 1,984 odd-index sidecars covering 233 blobs. Its head event matched the signed tip and both duty roots. Epoch 321 began with a missed slot at 10,272. The finalized event returned the post-state of block 10,271, which differs from the boundary state. Both roots matched the history in the final checkpoint. The complete checkpoint matched the public Beacon API and the independent C++ consensus and execution pair byte for byte. Only the independent pair used an execution engine in this run.

## Operations

The supported operations follow the [pinned Beacon APIs](https://github.com/ethereum/beacon-APIs/tree/21bc2c853978ec286b85a98e0eaf07546048d4d5). Requests use one HTTP/1.1 connection per response. The server supports four concurrent requests with a 16 KiB request-header limit, in addition to active event streams. Most routes support GET and HEAD. Events require GET. Attester, sync and PTC duties, validator liveness, sync committee and attestation rewards, validator identities and builders require POST. Validator and balance collections also support POST. It does not enable CORS.

| Path under `/eth/` | Behavior |
| --- | --- |
| `v1/events` | GET only. Subscribe to `head`, `head_v2` and `finalized_checkpoint` in follow mode. |
| `v1/node/version`, `v1/node/syncing` | Reports the latest block slot, distance from the processed state slot to the wall-clock slot, optimistic status and execution client connectivity. Processed missed slots count toward sync progress. The [contact window](REST-ENGINE.md#interpreting-the-flags) is 60 seconds. A positive distance sets `is_syncing`. The static checkpoint cannot catch up. |
| `v1/node/health` | Degraded HTTP 206 by default. `syncing_status` accepts a final HTTP response code from 200 to 599. |
| `v1/config/spec` | Effective numeric settings, fork versions and epochs, constants, domains, blob and gas schedules as JSON. |
| `v1/config/fork_schedule`, `v1/config/deposit_contract`, `v1/beacon/genesis` | Scheduled forks, deposit contract and genesis metadata from the supplied configuration and state. |
| `v1/beacon/states/{state_id}/root`, `.../fork`, `.../finality_checkpoints` | State metadata. The root route can also use [recent history](#recent-roots) without retaining earlier states. |
| `v1/beacon/states/{state_id}/validators/{id}` | Single validator by index or public key. Through Heze this is a 48-byte BLS public key. Izar accepts a 40-byte public key directly or left-padded with eight zero bytes. |
| `v1/beacon/states/{state_id}/validators` | Validator records, balances and statuses, optionally filtered by ID and status. |
| `v1/beacon/states/{state_id}/validator_balances` | Validator indices and balances in JSON or SSZ, optionally filtered by ID. |
| `v1/beacon/states/{state_id}/validator_identities` | POST for validator indices, public keys and activation epochs in JSON or SSZ. |
| `v1/beacon/states/{state_id}/pending_deposits`, `.../pending_partial_withdrawals`, `.../pending_consolidations` | Complete queues in state order as versioned JSON or SSZ. Before Electra the server returns 400. |
| `v1/beacon/states/{state_id}/builders` | POST for Gloas and later builder records with optional ID and status filters. |
| `v1/beacon/states/{state_id}/builder_pending_payments`, `.../builder_pending_withdrawals` | Gloas and later builder payments and withdrawals in state order as versioned JSON or SSZ. |
| `v1/beacon/states/{state_id}/proposer_lookahead` | Full Fulu or later proposer schedule in versioned JSON or SSZ. |
| `v1/beacon/states/{state_id}/sync_committees` | Current or next sync committee and four subnet assignments, from Altair through Heze. |
| `v1/beacon/states/{state_id}/ptc` | Ordered payload timeliness committee seats for a slot, as JSON or SSZ. Available from Gloas. |
| `v1/beacon/states/{state_id}/committees` | Current or next epoch committees in slot and index order. Each `validators` array preserves committee position. |
| `v1/beacon/states/{state_id}/randao` | State's RANDAO mix, optionally for a retained `epoch`. |
| `v1/validator/attestation_data` | Historical JSON or SSZ at the exact checkpoint slot. An execution-optimistic head returns 503. |
| `v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}` | Unsigned [local validator envelope](#local-validator-envelope) for the current Gloas or Heze slot in JSON or SSZ. |
| `v1/validator/payload_attestation_data` | Current Gloas or Heze slot only. Read a [local PTC observation](#payload-attestation-data) in JSON or SSZ. A missed block returns 204. |
| `v2/validator/aggregate_attestation` | Retrieve a [verified aggregate](#committee-attestations) by data root, slot and committee. An optimistic match returns 503. |
| `v1/validator/sync_committee_contribution` | Retrieve a [sync committee contribution](#sync-committee-contributions) by slot, subcommittee and block root. An optimistic match returns 503. |
| `v1/beacon/pool/sync_committees` | POST [signed sync committee messages](#sync-committee-message-submission) to an opt-in loopback publisher and retain acknowledged votes for contribution requests. |
| `v1/validator/contribution_and_proofs` | POST [signed sync contributions](#signed-sync-contribution-submission) for local verification and forwarding to the same loopback publisher. |
| `v1/validator/liveness/{epoch}` | POST validator indices for observed activity in the checkpoint epoch or its predecessor. |
| `v1/validator/prepare_beacon_proposer` | POST fee recipients to the opt-in [pre-Gloas preparation cache](#preparing-pre-gloas-proposers). |
| `v1/validator/register_validator` | POST signed JSON or SSZ [builder registrations](#pre-gloas-builder-registrations) to a configured loopback Builder API. |
| `v1/validator/beacon_committee_selections` | POST partial proofs for one epoch of attester duties to [distributed validator middleware](#distributed-validator-selections). |
| `v1/validator/sync_committee_selections` | POST partial proofs for current-slot sync subcommittees to [distributed validator middleware](#distributed-validator-selections). |
| `v1/validator/beacon_committee_subscriptions` | POST attester duties and aggregator flags to a [local subnet service](#committee-subscriptions). |
| `v1/validator/sync_committee_subscriptions` | POST sync committee seats and their exclusive expiry to a [local subnet service](#committee-subscriptions). |
| `v1/validator/duties/proposer/{epoch}`, `v2/validator/duties/proposer/{epoch}` | Both versions serve this epoch. V2 also serves the next epoch from Fulu when the lookahead covers it. |
| `v1/validator/duties/attester/{epoch}` | POST decimal validator index strings for current or next epoch duties in slot, committee and position order. |
| `v1/validator/duties/sync/{epoch}` | POST decimal validator index strings for all positions assigned to each participating validator in the current or following sync period. |
| `v1/validator/duties/ptc/{epoch}` | POST unique validator index strings for payload timeliness duties in the previous, current or next epoch. |
| `v1/beacon/rewards/sync_committee/{block_id}` | POST for signed rewards and penalties by validator for a supplied block or a block in verified history. |
| `v1/beacon/rewards/attestations/{epoch}` | POST for ideal and individual attestation rewards using the checkpoint at the end of the following epoch. |
| `v1/beacon/rewards/blocks/{block_id}` | JSON breakdown of consensus proposer rewards on an archived branch from Altair onward. |
| `v1/beacon/blocks/{block_id}/root` | Latest block root or a historical root from the [recent history](#recent-roots) or verified archive. The latest block can precede the state slot after skipped slots. |
| `v1/beacon/headers`, `v1/beacon/headers/{block_id}` | Verified signed header. Query the collection by `slot` and `parent_root`. |
| `v2/beacon/blocks/{block_id}` | Full signed block in JSON or SSZ. With no `Accept` header the server retains its SSZ default. |
| `v2/beacon/blocks/{block_id}/attestations` | All included attestations in block order, as versioned JSON or the SSZ list. |
| `v1/beacon/blobs/{block_id}` | Blobs recovered from verified archive columns, optionally filtered by `versioned_hashes`. |
| `v1/debug/beacon/data_column_sidecars/{block_id}` | Verified local data columns in ascending index order, optionally filtered by `indices`. |
| `v2/debug/beacon/heads`, `v2/debug/fork_choice`, `v1/debug/fork_choice` | JSON leaves and node data from [archive fork choice](#archive-fork-choice). V1 supports pre-Gloas forks only. |
| `v1/beacon/execution_payload_envelopes/{block_id}` | Archived signed envelope in JSON or SSZ from Gloas onward. |
| `v1/beacon/proposer_preferences` | [Signed proposer preferences](#signed-proposer-preferences) for a static Gloas or Heze checkpoint. |
| `v1/beacon/pool/proposer_slashings` | GET imported evidence or enable [proposer slashing submission](#proposer-slashing-submission) and read acknowledged evidence. |
| `v1/beacon/pool/bls_to_execution_changes` | GET imported operations or enable [BLS change submission](#bls-change-submission) and read acknowledged changes. |
| `v1/beacon/pool/voluntary_exits` | GET imported exits or enable [voluntary exit submission](#voluntary-exit-submission) and read acknowledged exits. |
| `v2/beacon/pool/attester_slashings` | GET imported evidence or enable [attester slashing submission](#attester-slashing-submission) and read acknowledged evidence. |
| `v1/beacon/pool/payload_attestations` | Gloas and Heze payload attestations from a [verified pool](#operation-pools), with an optional `slot` filter. |
| `v2/beacon/pool/attestations` | Signed [committee attestations](#committee-attestations) in file order. Filter by `slot`, `committee_index` or both. |
| `v1/beacon/blinded_blocks/{block_id}` | Deprecated companion route through Fulu. Returns 404 from Gloas. |
| `v1/beacon/light_client/bootstrap/{block_root}` | JSON or SSZ by verified block root from Altair through Heze. |
| `v1/beacon/light_client/updates` | Best available archive updates by sync committee period. |
| `v1/beacon/light_client/optimistic_update`, `.../finality_update` | Latest valid archive update for the requested type. |
| `v2/debug/beacon/states/{state_id}` | Binary SSZ with `Eth-Consensus-Version`. With `--archive-light`, this can include the finalized block’s post-state. Requests requiring JSON receive 406. |

Identifiers accept `head`, the exact slot or the matching 32-byte root. The aliases `genesis`, `finalized` and state-only `justified` resolve only when the snapshot establishes the requested identity. Unavailable objects return 404. Invalid identifiers return 400. The starting checkpoint reports execution optimism after the Bellatrix transition and on every later fork. In follow mode, [responses can refer to different execution payloads](REST-ENGINE.md#interpreting-the-flags). A trusted state root alone does not establish local execution validity or data availability. Izar SSZ and its `pq_signature` header field extend the pinned API, which specifies forks through Heze.

## Effective network configuration

The [spec endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/config/spec.yaml) serves GET and HEAD. The network reader and response use one table of numeric settings. The server renders the effective values once when opening the checkpoint. Integers use quoted decimal strings, byte values use hex and schedule entries are arrays of objects. `SECONDS_PER_SLOT` is available only for whole-second durations.

```sh
curl -fsS http://127.0.0.1:5052/eth/v1/config/spec
```

The response includes the selected preset and known fork schedule through Izar. Unscheduled forks retain the far-future epoch. The server includes `CONFIG_NAME` only for recognized public labels and omits unknown YAML fields and internal replay options. The experimental EIP-7805 and EIP-8198 settings in the upstream network files fall outside the supported schedule. The [HTTP tests](../tests/rest.py) compare supported values with both pinned presets, custom overrides and the Orb network configuration.

## Signed block and included attestations

Supply `--block` or a verified archive for the [full block](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/blocks/block.v2.yaml), included attestations and blinded block routes. Without the signed block they return 404. The JSON envelope includes `version`, `execution_optimistic`, `finalized` and `data`. JSON and SSZ both return the fork in `Eth-Consensus-Version`.

The pinned [block attestations API](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/blocks/attestations.v2.yaml) defines v2 JSON. This server additionally accepts `application/octet-stream` and returns the exact SSZ list contained in the block. An empty list yields zero bytes. Bitlists retain their SSZ delimiters. From Electra each attestation includes `committee_bits`. On Izar the `pq_signatures` array carries the individual signatures.

The deprecated [blinded block route](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/blocks/blinded_block.yaml) returns the original block on Phase 0 and Altair. From Bellatrix through Fulu the server replaces the execution payload with its header and checks the resulting block root against the signed block.

```sh
curl -fsS -H 'Accept: application/json' http://127.0.0.1:5052/eth/v2/beacon/blocks/head
curl -fsS http://127.0.0.1:5052/eth/v2/beacon/blocks/head/attestations
curl -fsS -H 'Accept: application/octet-stream' \
    http://127.0.0.1:5052/eth/v2/beacon/blocks/head/attestations -o attestations.ssz
```

## Light client bootstrap

The [bootstrap endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/light_client/bootstrap.yaml) accepts the exact 32-byte beacon block root. A slot or an alias such as `head` returns 400. The server requires the block's immediate post-state. It returns 404 for unknown roots, a state advanced past the block by empty slots, Phase 0 or Izar. Use `--archive-light` to also collect historical bootstraps while replaying blocks.

Altair and Bellatrix need only the trusted post-state. From Capella through Heze, supply the signed block with `--block` or select an archive that ends at the checkpoint. Genesis is a special case. The server reconstructs the unsigned genesis body and checks its root against the trusted header before deriving the execution proof. From Capella through Fulu the bootstrap proves the execution payload header. Gloas and Heze prove the parent execution block hash committed by the bid.

The server builds the current sync committee branch, checks the encoded result with `LightStore` and caches both JSON and SSZ before listening. JSON includes `version` and `data`. Both encodings include `Eth-Consensus-Version`. To check the SSZ with the standalone client, use an independently trusted block root and the network's genesis validators root.

```sh
make -j6 build/light
curl -fsS -H 'Accept: application/octet-stream' \
    "http://127.0.0.1:5052/eth/v1/beacon/light_client/bootstrap/$TRUSTED_BLOCK_ROOT" \
    -o bootstrap.ssz
build/light config.yaml "$GENESIS_VALIDATORS_ROOT" "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT" \
    "$FORK:bootstrap.ssz"
```

Set `FORK` to the block's fork name in lowercase. The bootstrap initializes the light client at the caller's trusted root. It cannot establish that the root is finalized, verify execution or provide later light client updates.

The [HTTP light client](LIGHT-JSON.md#sync-from-a-beacon-api) can also request the same bootstrap directly. Pass the `bootstrap` action for a snapshot without archive history.

## Recent roots

The [mainnet regression](../tests/rest_recent.py) reads both SSZ root
vectors directly from the pinned Fulu state at slot 15,985,728. On GCP,
lookups by slot and digest matched 129 states and 126 blocks, including
the finalized boundary at 15,985,664. The three missed slots returned
state roots and HTTP 404 for block roots. Execution remained optimistic.
Run `python3 -B tests/rest_recent.py build/beacon-rest "$end_ssz"` with
the [mainnet replay checkpoint](MAINNET-ENGINE.md).

The [state root](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/root.yaml) and [block root](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/blocks/root.yaml) routes use the two history vectors covered by the trusted state root. No archive is required. For a state at slot `S`, these vectors cover up to `SLOTS_PER_HISTORICAL_ROOT` previous slots, ending at `S - 1`. The server resolves the current slot separately. A root lookup searches only the retained interval. A historical root alone cannot supply a signed header, validator registry or SSZ state.

```sh
api=http://127.0.0.1:5052/eth/v1/beacon
curl -fsS "$api/states/finalized/root"
curl -fsS "$api/states/justified/root"
curl -fsS "$api/blocks/finalized/root"
```

For a missed slot the state advances and the block root repeats. A numeric block query for that slot returns 404. At a missed epoch boundary, the state alias selects the boundary state while the block alias selects the earlier block. Both require the recorded block root at the boundary to match the checkpoint. After the history wraps, the earliest block entry lacks a predecessor. The server withholds that block when it cannot establish the block's slot independently. The state at that slot remains addressable.

History before Bellatrix has no execution payload. When the state has passed the Merge, the roots alone cannot place the transition within Bellatrix, so a query that lacks other evidence returns 404 for that fork. From Capella onward roots remain optimistic unless covered by local execution validation. If a verified archive block is available it takes precedence. A changed or missing archive file still returns 503.

## Verified block history

To serve earlier blocks, select a single branch from a [local archive](ARCHIVE.md). Pass each published range directory under `ranges/` as a separate `--archive-range` in chronological order. Obtain the initial state root, terminal block root and checkpoint state root independently. The terminal block must be the checkpoint's latest block.

```sh
build/beacon-rest --config config.yaml --port 5052 \
    --state-root "$CHECKPOINT_STATE_ROOT" \
    --archive-state initial.ssz --archive-state-root "$INITIAL_STATE_ROOT" \
    --archive-head-root "$TERMINAL_BLOCK_ROOT" \
    --archive-range "$FIRST_RANGE" --archive-range "$SECOND_RANGE" checkpoint.ssz
```

Before listening, the server checks both states' genesis information and replays the branch with the [archive responder](ARCHIVE-REQ.md). It verifies parent links, signatures, state roots, supplied envelopes, execution block hashes and range boundaries. A missing range, conflicting root or invalid object aborts startup. Replay does not establish execution validity, fork choice or data availability. The server keeps the same execution optimism rules even if a manifest records an Engine check.

The block, root, header, attestation and blinded block routes accept slots and roots from the selected branch. `finalized` resolves when the checkpoint's finalized block is present. A query by `parent_root` finds the next actual child across missed slots. For a missed slot, a single-block request returns 404 and the header collection returns an empty list. The initial state supplies no signed block of its own. State queries use the current checkpoint by default. With `--archive-light`, all 20 state operations and the debug state route can also read one verified finalized post-state.

```sh
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/headers/finalized
curl -fsS "http://127.0.0.1:5052/eth/v1/beacon/headers?parent_root=$PARENT_ROOT"
curl -fsS -H 'Accept: application/octet-stream' \
    http://127.0.0.1:5052/eth/v2/beacon/blocks/15 -o block-15.ssz
```

Keep the archive under trusted local control. The server retains a path and digest for each verified file and checks each archived block read against its digest. A removed or changed file returns 503. With `--block`, the independently verified head is served from memory. The head root always comes from the checkpoint.

### Archive fork choice

Add `--archive-fork-choice` to the verified archive options to inspect a local fork-choice replay. The [heads route](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/debug/heads.v2.yaml) lists viable leaves. The [V2 tree](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/debug/fork_choice.v2.yaml) also includes earlier retained nodes, raw weights in Gwei, per-node checkpoints and payload committee counts. From Gloas, empty and full nodes link to the same block's pending node. A full node requires a verified envelope. PTC counts include each voting seat, even when a validator has more than one. Izar blocks carry no PTC aggregates, so these counts stay zero in Izar archive replay.

```sh
build/beacon-rest --config config.yaml --state-root "$CHECKPOINT_STATE_ROOT" \
    --archive-state initial.ssz --archive-state-root "$INITIAL_STATE_ROOT" \
    --archive-head-root "$TERMINAL_BLOCK_ROOT" --archive-range "$FIRST_RANGE" \
    --archive-fork-choice --archive-anchor-block initial-block.ssz \
    --archive-anchor-envelope initial-envelope.ssz checkpoint.ssz

curl -fsS http://127.0.0.1:5052/eth/v2/debug/beacon/heads
curl -fsS http://127.0.0.1:5052/eth/v2/debug/fork_choice
```

The archive must stay within one fork from Deneb onward. Supply the post-state of a block at an epoch boundary and its signed `--archive-anchor-block`. The replay treats the trusted anchor as initially justified and finalized. From Gloas, use `--archive-anchor-envelope` to provide a signed anchor envelope absent from the archive. A child that builds on the anchor payload requires this evidence. Supplying the same envelope twice fails startup. For Deneb, Electra, Fulu or Izar genesis omit both anchor file flags. The terminal state must be at the terminal block's slot. The interval spans at most 255 slots. The terminal state is capped at 128 MiB and its size times the number of slots including the anchor must fit 2 GiB. These limits estimate replay memory.

The archive captures only one branch and the votes included in its blocks. It has no gossip history or arrival times. The server replays blocks at slot end to avoid assigning proposer boost. It assumes availability for fork choice and marks execution optimistic when ancestry depends on a non-genesis checkpoint or a payload without a local Engine verdict. The replay is separate from canonical archive selection. Its selected head and assumptions are in `extra_data`. The server retains immutable JSON after verification and releases the fork-choice store, so later file mutations cannot alter this view.

The [deprecated V1 route](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/debug/fork_choice.yaml) returns a top-level object through Fulu. From Gloas it returns 400 directing readers to V2. All three routes require JSON, accept no query parameters and return 503 without archive fork choice.

### Blobs from archive columns

The [blobs endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/blobs/blobs.yaml) uses the signed blocks replayed from the selected archive. For Fulu and later, provide a local directory of raw SSZ column lists and the pinned Ethereum KZG setup. On Gloas and later you can use the `columns/` directory in a [range published with column retention](ARCHIVE.md).

```sh
build/beacon-rest --config config.yaml --state-root "$CHECKPOINT_STATE_ROOT" \
    --archive-state initial.ssz --archive-state-root "$INITIAL_STATE_ROOT" \
    --archive-head-root "$TERMINAL_BLOCK_ROOT" --archive-range "$FIRST_RANGE" \
    --archive-columns "$FIRST_RANGE/columns" \
    --require-columns .deps/c-kzg/src/trusted_setup.txt checkpoint.ssz

api=http://127.0.0.1:5052/eth/v1/beacon/blobs
curl -fsS "$api/head?versioned_hashes=$VERSIONED_HASH"
curl -fsS -H 'Accept: application/octet-stream' "$api/$BLOCK_ROOT" -o blobs.ssz
```

Each file uses the unpadded decimal slot, for example `7814.ssz`, and contains an uncompressed Beacon API SSZ list of 64–128 distinct sidecars in any order. For Fulu, the signed header on every sidecar must match the replayed block, including its proposer signature. The server checks the ordered commitments against the block body and verifies their Merkle branch to the body root. For Gloas and later, it checks the signed bid, slot and block root.

The server verifies every supplied KZG proof, reconstructs the blobs and checks the recovered commitments and regenerated columns. A malformed file, insufficient columns or invalid proof stops startup. A missing file leaves that slot without local blobs. The server accepts at most 128 blobs per block and retains up to 512 blobs (64 MiB) across all ranges. It releases the column files and trusted setup before listening. Changes to those files then have no effect. A changed or removed signed block file returns 503. These local checks make no claim about availability on the network.

Select a signed block by slot, block root, `head` or `finalized`. The response defaults to JSON with `execution_optimistic`, `finalized` and a `data` array of hex blobs. SSZ concatenates the 131,072-byte blobs without offsets. The endpoint follows the block's commitments, including those in a pending or skipped bid. Successful recovery establishes neither execution payload inclusion nor execution validity.

With no filter all commitments retain their positions, including duplicates. Pass distinct `0x`-prefixed 32-byte versioned hashes as repeated `versioned_hashes` parameters or a comma-separated list. The server returns one blob per match in order of first occurrence in the block. It ignores unknown hashes. Duplicate or malformed filters return 400.

An empty commitment list or a filter with no matches yields an empty response list even without a column directory. A missing signed block or missing data for a matching commitment returns 404. The initial checkpoint and a standalone `--block` do not supply replayed blocks. The endpoint returns 400 before Deneb. It can inspect commitments on Deneb and Electra but has no local recovery source for those forks.

### Data column sidecars

The [debug sidecar endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/debug/data_column_sidecars.yaml) uses the same [verified archive columns](#blobs-from-archive-columns). It returns only the sidecars supplied for that signed block. For example, a file with indices 64 through 127 can reconstruct all the blobs, but a request for indices 0 through 63 still returns an empty list. The server keeps up to 156.25 MiB of checked sidecar SSZ in addition to the recovered blobs. It streams responses in HTTP chunks and rechecks the signed block's digest on each request.

```sh
api=http://127.0.0.1:5052/eth/v1/debug/beacon/data_column_sidecars
curl -fsS "$api/head?indices=127,64&indices=92"
curl -fsS -H 'Accept: application/octet-stream' "$api/$BLOCK_ROOT" -o columns.ssz
```

Omit `indices` for all locally held columns, or supply distinct decimal indices from 0 through 127. Results always follow ascending index order. Unknown parameters, duplicate indices and invalid indices return 400. A verified block with no matching local columns returns 200 with an empty list. Missing signed blocks return 404 and changed block files return 503. The endpoint returns 400 before Fulu.

Both formats include `Eth-Consensus-Version` for the requested block. JSON includes `version`, `execution_optimistic`, `finalized` and `data`. Each row contains `index`, `column` and `kzg_proofs`. Fulu rows also carry `kzg_commitments`, `signed_block_header` and `kzg_commitments_inclusion_proof`. Gloas and later rows carry `slot` and `beacon_block_root` instead. The Izar devnet uses that same layout and the version `izar`. SSZ encodes a list of variable-size sidecars with offsets for the returned subset. An empty SSZ list has zero bytes.

### Historical light client data

Add `--archive-light` to the archive command to collect light client proofs as each verified block and its immediate post-state pass through replay. The [C++ light client responder](LIGHT-REQ.md) serves the same verified objects over the request and response protocols. This optional step adds proof computation and retains committee branches, selected updates and bootstraps in memory. No results are exposed until the whole branch and selected terminal block have passed verification. Requests read these cached results. The selected branch acts as the local canonical chain for this offline view.

```sh
build/beacon-rest --config config.yaml --state-root "$CHECKPOINT_STATE_ROOT" \
    --archive-state initial.ssz --archive-state-root "$INITIAL_STATE_ROOT" \
    --archive-head-root "$TERMINAL_BLOCK_ROOT" --archive-range "$FIRST_RANGE" \
    --archive-light checkpoint.ssz

api=http://127.0.0.1:5052/eth/v1/beacon/light_client
curl -fsS "$api/updates?start_period=0&count=2"
curl -fsS -H 'Accept: application/octet-stream' "$api/finality_update" -o finality.ssz
curl -fsS "$api/optimistic_update"
```

During archive replay, the server also retains at most one extra SSZ state in memory for [light client checkpoint downloads](LIGHT-JSON.md#save-a-verified-checkpoint). This is the immediate post-state of the block named by the terminal snapshot's finalized checkpoint, when that state was verified in the selected history. Request it at `/eth/v2/debug/beacon/states/{state_id}` by state root or exact block slot. The `finalized` state alias resolves to this copy only if the block lies at the start of the finalized epoch. If the boundary slot was missed, the earlier block's state and the boundary state are different. A state outside the retained history returns HTTP 404.

The same [state identifiers](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/params/index.yaml) select the retained post-state under `/eth/v1/beacon/states/{state_id}/`. The first such request decodes the retained bytes, checks their state root again and builds separate validator, committee and queue indexes. Concurrent requests share that read-only view for the lifetime of the snapshot. This costs extra memory for the older registry and indexes. A debug SSZ download alone needs none of these indexes.

Historical responses report `finalized: true` based on the terminal checkpoint. The `finality_checkpoints` data still describes the older state's own view. Optimism and fork-specific fields also come from the older state. Head duties, rewards and pool queries continue to use the original checkpoint.

```sh
states=http://127.0.0.1:5052/eth/v1/beacon/states
curl -fsS "$states/finalized/root"
curl -fsS -H 'Content-Type: application/json' -d '["0","1"]' "$states/finalized/validator_balances"
```

The terminal fork must lie between Altair and Heze. A verified genesis body can seed the first bootstrap. For other starting states, collection begins with the first replayed block with a sync committee. The collector keeps bootstraps for that initial block and finalized epoch boundaries, including the last block before a boundary when its slot was missed. A later archive can advance finality to a block before its first available body. Until replay reaches an available finalized block, the server withholds that incomplete collection and returns 404. The current snapshot's own bootstrap remains independent.

[Range requests](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/light_client/updates.yaml) require unsigned decimal `start_period` and `count`. The response begins with the earliest available update in that window and stops at the first gap or 128 results. Zero count and empty windows return an empty array or zero bytes. Each JSON array item carries its own `version` and `data`. Each binary item starts with an eight-byte little-endian length covering its four-byte fork digest and SSZ payload. The digest and version use the attested block's fork, even when a later fork supplied the signature. Strip the length and digest before passing an individual update to `build/light`.

The latest [optimistic](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/light_client/optimistic_update.yaml) and [finality](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/light_client/finality_update.yaml) responses each contain a single versioned JSON object or raw SSZ with `Eth-Consensus-Version`. Both require a sync aggregate with participation. Finality also requires a proven branch. Missing objects return 404. An update may have too few participants to advance a light client's trusted committee.

### Preparing pre-Gloas proposers

Enable `--prepare-proposers LIMIT` on a trusted loopback listener to
accept the [pre-Gloas proposer preparation request](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/prepare_beacon_proposer.yaml).
The limit is 1 to 65,536 distinct active entries. The route is disabled
by default and returns 404 from Gloas onward. A local client must send
a loopback Host header and omit Origin.

POST a JSON array of objects with decimal string `validator_index` and
20-byte hex `fee_recipient`. The listener accepts unknown and inactive
indices. It validates the entire batch before applying updates, with the
last occurrence of an index winning. Success returns 200 with an empty
body. Invalid entries and capacity failures return 400. The request
limits are 2,048 entries and 256 KiB.

Entries last for the wall-clock epoch of submission and the next two
epochs, including across checkpoint refreshes. Restarting clears them.
The listener provides a local lookup for a future block producer. It
does not produce a block, sign anything or change the served state.

### Pre-Gloas builder registrations

Set `--builder-registration-port PORT` to enable the
[registration endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/register_validator.yaml)
on a trusted host. Choose a port from 1 to 65,535 distinct from the REST
listener. Only use this option with a trusted local builder. Any local
client can submit signed registrations. The listener requires a loopback
Host header and rejects requests with an Origin header.

Send `POST /eth/v1/validator/register_validator` with Content-Length and
either a JSON array of signed registrations or `application/octet-stream`
containing concatenated 180-byte SSZ records. The limits are 512 records
and 256 KiB per batch. The server filters unknown and exited validators
using the loaded registry and the later of the checkpoint and wall-clock
epochs. A lagging checkpoint can lack recent deposits or exits. For
active and pending validators, it checks the
[builder signature](https://github.com/ethereum/builder-specs/blob/fce64468a81a87892d7cb9b4858272bb3d010e50/specs/bellatrix/builder.md#verify_registration_signature)
with the network's genesis fork version and a zero validators root, and
rejects timestamps over ten seconds ahead. A malformed record or invalid
eligible signature rejects the entire batch before forwarding.

The server posts the retained records as one JSON list to
`http://127.0.0.1:PORT/eth/v1/builder/validators`. It disables proxies
and redirects, sends no caller headers or credentials, and waits up to
four seconds. The builder is responsible for registration history and
timestamp ordering. A builder 200 or a fully filtered batch produces an
empty 200. A builder rejection returns 400. A missing builder, transport
failure, or other response status returns 500. Unsupported media returns
415. From Gloas the endpoint returns 404. The listener does not sign,
retain registrations, or request bids.

The [loopback test](../tests/rest.py) with `--replay-fork` uses a
[public Flashbots registration](https://github.com/flashbots/mev-boost-relay/blob/7acedf38425f0e43a5b628d29f78ba55586ae502/internal/investigations/validator-registration-signature-check/main_test.go#L17-L21),
synthetic Fulu registries and a disposable local HTTP receiver. It checks
both encodings, filtering, invalid signatures, domain changes, redirects
and builder status handling.

### Committee subscriptions

Use `--subscription-port PORT` with a trusted subnet service on the same
machine and network. Both POST routes return 501 by default. As in
[Lighthouse's API](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/validator/mod.rs#L1133-L1186),
the listener hands subscriptions to a separate networking component.
Here it sends the checked batch to the same route on `127.0.0.1:PORT`.
That service must implement subnet discovery, gossip membership and
aggregation. The REST process has no peer network of its own.

The checkpoint must be in the current wall-clock epoch, at or before the
current slot. A stale or future checkpoint returns 503. Subnet preparation
can use an optimistic checkpoint. It never authorizes signing.

- [Beacon subscriptions](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/beacon_committee_subscriptions.yaml)
  use `validator_index`, `slot`, `committee_index` and `committees_at_slot`
  from the attester duty plus a boolean `is_aggregator` from the caller.
  The listener checks membership for the specified committee and slot
  from the current slot through the known next epoch. It preserves every
  validator even if several share a subnet. Send one entry per validator
  per epoch. The caller determines aggregator eligibility.
- [Sync subscriptions](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/sync_committee_subscriptions.yaml)
  use `validator_index`, a nonempty array of distinct `sync_committee_indices`
  and an exclusive `until_epoch`. The listener checks every seat against the
  current or next sync committee at `until_epoch - 1`. Send one entry per
  validator per period. [Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/validator_client/validator_services/src/sync_committee_service.rs#L663-L677)
  sets this expiry to the first epoch of the following period.

POST a JSON array of at most 2,048 entries and 256 KiB. Use decimal
strings for integers. Any local client can call an enabled listener.
A loopback Host is required and an Origin header returns 403. The server
checks the entire array before forwarding it once without caller headers,
proxies or redirects. An empty array succeeds locally. Otherwise a 200
requires the service to acknowledge the batch within four seconds. This
cannot establish peer connectivity. The server propagates 400 and 503
from the service and maps other failures to 500.

The [loopback tests](../tests/rest_selections.py) exercise both routes
against published Altair duties and a disposable HTTP receiver. They
check invalid seats, duplicate fields, expiry, redirects and stale states.

### Distributed validator selections

Set `--selection-middleware-port PORT` to connect a trusted local DVT
middleware. The middleware exchanges shares and combines proofs. The
beacon listener checks duties before forwarding and verifies the combined
proofs before returning them. Both routes return 501 by default. Any local
client can use an enabled listener. Neither route signs messages.

Send a JSON array following the [Beacon API selection schemas](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/types/selection.yaml)
and [Lodestar's field layout](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/packages/api/src/beacon/routes/validator.ts#L214-L243).
Each entry carries decimal strings for `validator_index` and `slot`, and
a 96-byte hex `selection_proof`. Sync entries also include a decimal
`subcommittee_index`. The listener requires a loopback Host, rejects
Origin headers and accepts up to 512 entries and 256 KiB.

- [Beacon selections](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/beacon_committee_selections.yaml)
  cover one epoch per request, either current or next, with each validator
  assigned to the given slot.
- [Sync selections](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/sync_committee_selections.yaml)
  cover the current slot. The following slot selects committee membership
  at rotation. The current slot determines the signing domain.

Both require a non-optimistic checkpoint in the current wall-clock epoch
and support BLS duties through Heze. The listener posts the array to the
same path on `127.0.0.1:PORT` without forwarding caller headers, following
redirects or using proxies. Only the middleware can validate individual
shares. It must return one combined proof per entry in request order
within four seconds. The listener checks every proof against the validator
public key and network domain. A changed duty or invalid proof rejects
the whole response with 500. Expired duty windows return 503.

The [loopback test](../tests/rest_selections.py) uses published Altair
networking vectors for the combined proofs and a mock middleware. Run
`python3 -B tests/rest_selections.py build --vectors ../eth-cl-refs/vectors/tests`.

### Local validator envelope

The [validator endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/execution_payload_envelope.yaml)
requires a static Gloas or Heze post-block checkpoint with a self-build
bid. Supply the uncompressed SSZ from `build-payload --request-out` via
`beacon-rest --local-payload-request FILE`. Follow mode excludes this
option. At startup, the server checks the request against the bid and the
trusted state. Checks include both parents, the timestamp, execution
requests, expected withdrawals, versioned hashes and execution block hash.

Query `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`
with a decimal slot and full beacon block root. The server rechecks the
wall slot for each request. A stale slot, different root or missing local
payload returns 404. The response includes `Eth-Consensus-Version` and
contains an unsigned envelope. This route does not fetch an execution
payload, use a signed archive entry, sign or publish. A matching request
file alone cannot establish execution validity.

### Signed execution payload envelopes

The [signed envelope endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/execution_payload/envelope_get.yaml) uses the verified archive. Select a Gloas or later block by beacon block root, slot, `head` or `finalized`. A block by itself contains a bid. The server returns the separately verified signed envelope when available, including a recovered anchor envelope or a verified terminal envelope. An envelope at the tip can still be skipped by the next proposer. The response establishes availability of that signed object only.

```sh
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/execution_payload_envelopes/head
curl -fsS -H 'Accept: application/octet-stream' \
    http://127.0.0.1:5052/eth/v1/beacon/execution_payload_envelopes/16 -o envelope-16.ssz
```

Both formats include `Eth-Consensus-Version` for the selected slot. JSON uses `signature` for both BLS and Orb's 2,264-byte Izar signature. The `finalized` flag refers to the beacon block. Only static archives serve stored envelopes. These responses always report `execution_optimistic: true` because the archive has no attached Engine. Missed slots, skipped bids without stored envelopes, pending tips and pre-Gloas blocks return 404. A changed or removed verified envelope returns 503.

## Validator records, balances and identities

Both [validators](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/validators.yaml) and [balances](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/validator_balances.yaml) accept validator indices and public keys. GET accepts up to 64 IDs as repeated `id` parameters or comma-separated values. Larger GET lists return 414. POST accepts up to 2,048 IDs in a JSON body of at most 256 KiB. Larger POST requests return 413. Use `Content-Length` and `Content-Type: application/json` with a body.

List values in query strings accept literal commas and the encoded delimiters `%2C` and `%2c`. For example, `?id=1%2C2` selects validators 1 and 2. The same rule applies to status filters, event topics, column indices and blob versioned hashes. Empty items and duplicate IDs still fail, and the server counts items after splitting the list.

- For validator records, use the GET `status` filter or POST an object with `ids` and `statuses` arrays. Omitted, null or empty arrays leave that filter unrestricted. The status filter accepts individual statuses such as `active_ongoing` and the groups `pending`, `active`, `exited` and `withdrawal`. A row must match the ID filter and any one requested status.
- For balances, POST a JSON array of IDs. An empty array or absent body selects every balance. Request `application/octet-stream` for the SSZ list of little-endian uint64 index and balance pairs.
- For [identities](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/validator_identities.yaml), use the same POST format and ID limits as for balances. An empty array or absent body selects every identity. Each 64-byte SSZ record contains the index, a 48-byte public key and the activation epoch. The identity endpoint left-pads Izar keys with eight zero bytes in both JSON and SSZ.

Unknown IDs are omitted. Duplicate filter values return 400. An index and a key identifying the same validator yield one row. All three collections return rows in ascending index order. The server builds a shared key lookup table on the first public key request.

The first request streams roughly 64 KiB HTTP chunks. After a complete, unfiltered JSON response, the server reserves its measured length from a shared 16 MiB budget per immutable snapshot. A second request fills the entry and subsequent requests reuse the bytes with `Content-Length`. Filtered, binary and over-budget responses keep streaming. A new snapshot starts with an empty cache.

The server writes each JSON row directly into the worker’s chunk buffer. Individual validator lookups and streamed records use the same field encoder. [Registry tests](../tests/rest.py) compare the returned fields against SSZ records across the ten supported forks. The [mainnet genesis checks](UPSTREAM-REST.md) cover all three collections across chunk boundaries.

```sh
state=http://127.0.0.1:5052/eth/v1/beacon/states/head
curl -fsS "$state/validators?id=10,27&status=active"
curl -fsS -H 'Content-Type: application/json' --data '{"ids":["10","27"],"statuses":["active"]}' \
    "$state/validators"
curl -fsS -H 'Content-Type: application/json' -H 'Accept: application/octet-stream' \
    --data '["10","27"]' "$state/validator_balances" -o balances.ssz
curl -fsS -H 'Content-Type: application/json' --data '["10","27"]' "$state/validator_identities"
```

An Izar validator record follows the [pinned Rattle schema](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/beacon_api/src/containers.rs). It returns the unpadded `pubkey`, numeric `version` as a decimal string, `vrf_root`, `execution_address` and `max_effective_balance` alongside the shared balance, slashing and lifecycle fields. The Izar validator record omits legacy `withdrawal_credentials`.

## Operation pools

Load any combination of pools at startup. Each file holds an uncompressed SSZ list of signed operations. All pool routes support GET and HEAD with JSON. A successful response lists the records in file order under `data`.

| Flag | Contents | Supported checkpoints |
| --- | --- | --- |
| `--pool-proposer-slashings FILE` | [Two conflicting signed headers per proposer](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/proposer_slashings.yaml) | Phase 0 through Heze, plus Izar with `pq_signature` |
| `--pool-bls-changes FILE` | [Signed BLS to execution changes](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/bls_to_execution_changes.yaml) | Capella through Heze |
| `--pool-voluntary-exits FILE` | [Signed voluntary exits](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/voluntary_exits.yaml) | Phase 0 through Heze |
| `--pool-attester-slashings FILE` | [Conflicting indexed attestations](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/attester_slashings.v2.yaml) | Phase 0 through Heze, plus Izar with `pq_signatures` |
| `--pool-payload-attestations FILE` | [Signed PTC aggregates](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/payload_attestations.yaml) | Gloas and Heze |
| `--pool-attestations FILE` | [Signed committee attestations](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/attestations.v2.yaml) | Phase 0 through Heze |

The server verifies every signature and checks slashability, withdrawal credentials or exit eligibility at the checkpoint. A signed exit must already be valid at that epoch. From Deneb onward, exit signatures use the Capella fork version. Each proposer, withdrawal credential change or exit may appear once per validator within its own pool.

Attester slashings require the SSZ list offset table, including a four-byte offset of 4 for a single record. Each record must establish at least one additional slashable validator. During the configured slashing pause, only an empty list is accepted. Izar checks the witness limit per slashing. The V2 response carries the checkpoint fork in both `version` and `Eth-Consensus-Version`.

The payload attestation pool accepts one aggregate per combination of payload presence and blob availability at the checkpoint head. It verifies the committee signatures and rejects overlapping voters across different aggregates. The response includes the fork version and supports SSZ as well as JSON. A different `slot` filter returns an empty list. The [fixture tests](../tests/rest_payload_attestation.py) use signed votes from the pinned fork-choice vectors. This route cannot determine when an envelope arrived or generate live votes.

Payload attestations are limited to four fixed-size records. Other files are limited to 1,024 records and 1 MiB each. Any invalid import stops startup. A supplied empty file returns an empty array. Without an import or an enabled publisher for that pool, GET returns 404.

The imported lists remain fixed until restart. The server never applies the imported operations to the checkpoint or broadcasts them. The flags cannot be combined with `--follow-source`. The JSON layout follows the [Nimbus GET handlers](https://github.com/status-im/nimbus-eth2/blob/0608140f37b2abf9ac3a3bbc1d5579fc0904e019/beacon_chain/rpc/rest_beacon_api.nim#L1540-L1573) and the [Lighthouse slashing pool test](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/tests/tests.rs#L3715-L3726). Izar headers extend the pinned API.

```sh
curl -fsS 'http://127.0.0.1:5052/eth/v1/beacon/pool/proposer_slashings'
curl -fsS 'http://127.0.0.1:5052/eth/v1/beacon/pool/bls_to_execution_changes'
curl -fsS 'http://127.0.0.1:5052/eth/v1/beacon/pool/voluntary_exits'
curl -fsS 'http://127.0.0.1:5052/eth/v2/beacon/pool/attester_slashings'
python3 -B tests/rest_operation_pool.py build/beacon-rest ../eth-cl-refs/vectors/tests
python3 -B tests/rest_evidence_pool.py build ../eth-cl-refs/vectors/tests
```

The [regression test](../tests/rest_operation_pool.py) uses signed Fulu and Izar gossip fixtures. It requires `beacon` alongside `beacon-rest` to compute the root of a disposable current checkpoint. It compares every JSON field to the input SSZ and checks invalid signatures, mismatched headers, duplicate validators, malformed files and concurrent reads during publication. The [exit and attester slashing tests](../tests/rest_evidence_pool.py) exercise both signature formats, malformed SSZ offsets, the slashing pause and signed Fulu exits after 512 empty slots.

### Proposer slashing submission

Use `--slashing-publisher-port PORT` with a trusted Beacon API publisher
on the same network and IPv4 loopback. This enables
[POST /eth/v1/beacon/pool/proposer_slashings](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/proposer_slashings.yaml)
and conflicts with `--pool-proposer-slashings`. By default POST returns
405. Any local non-browser process can submit evidence when enabled.
Valid evidence can lead to penalties if included on chain.

Send one JSON object up to 16 KiB with `signed_header_1` and
`signed_header_2`. Following [Lighthouse's handler](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/beacon/pool.rs#L277-L320),
the server verifies the evidence, publishes the first valid proof for
each proposer and stores it after acknowledgment. It uses the
[gossip checks](../src/rules_slashings.inc) for conflicting headers at
the same slot, slashability at the checkpoint epoch and both signatures.
Izar uses `pq_signature` on each header as an extension. Only a checkpoint
in the current epoch can accept submissions. Execution optimism does
not affect this consensus check.

The server sends a canonical JSON object to the publisher on the same
path. HTTP 200 makes the evidence visible in GET and HEAD. Other replies
or timeouts return 500 and leave the entry eligible for retry. The
publisher handles gossip and may already have broadcast the evidence.
Repeated valid submissions for that proposer succeed without another
publication. Malformed or invalid submissions return 400. A busy writer,
stale checkpoint or full pool returns 503.

The pool starts empty on each snapshot, holds up to 1,024 proposers
and lists records by ascending proposer index. Reads continue during
publication. Submissions never change the checkpoint or its balances.

### Attester slashing submission

`--attester-slashing-publisher-port PORT` enables
[POST /eth/v2/beacon/pool/attester_slashings](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/attester_slashings.v2.yaml)
with a trusted Beacon API publisher on IPv4 loopback for the same network.
It conflicts with `--pool-attester-slashings`. POST returns 405 by default.
When enabled, any local non-browser process can submit evidence that
could lead to penalties on chain.

Send one JSON object containing `attestation_1` and `attestation_2` with
`Eth-Consensus-Version` set to the checkpoint fork. The limit is 4 MiB.
Following [Lighthouse's slashing handler](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/beacon/pool.rs#L383-L455),
the server verifies conflicting votes and both signatures before
publishing new evidence. Both indexed attestations must have strictly
increasing indices and share at least one slashable validator. Izar
uses one entry in `pq_signatures` per attester as an extension.

Malformed or invalid evidence returns 400. A checkpoint outside the
current epoch, a configured slashing pause, a busy writer or a full
pool returns 503. A valid submission covering only previously reported
validators succeeds without another publication.

The loopback publisher receives canonical JSON and the checkpoint fork
header on the same path. It handles gossip. HTTP 200 makes the evidence
visible to GET and HEAD. Other responses and timeouts return 500 and
allow retry even if the publisher already broadcast the evidence.
The pool starts empty per snapshot and holds up to 1,024 proofs and
8 MiB of encoded records. The checkpoint remains unchanged.

### BLS change submission

`--bls-change-publisher-port PORT` enables
[POST /eth/v1/beacon/pool/bls_to_execution_changes](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/bls_to_execution_changes.yaml)
with a trusted Beacon API publisher on IPv4 loopback for the same chain.
The default is 405. The flag conflicts with `--pool-bls-changes`. Any
local non-browser process can submit signed operations when enabled.
**Inclusion permanently sets the validator's withdrawal address.**

The input is a JSON array of up to 512 signed changes and 256 KiB.
Each entry has a `signature` and a `message` containing `validator_index`,
`from_bls_pubkey` and `to_execution_address`. A current-epoch checkpoint
from Capella through Heze is required. The server uses the
[consensus checks](../src/rules_slashings.inc) to match the withdrawal
key against the validator's BLS credentials and verify the signature
over the destination and other message fields using the genesis domain.
Execution optimism does not affect this check.

Following [Lighthouse's handler](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/beacon/pool.rs#L54-L143),
valid new changes in a mixed batch still go to the publisher. HTTP 400
lists zero-based row indices under `failures` for invalid changes.
Malformed JSON, duplicate keys and invalid nesting reject the whole
request. Identical changes succeed without another publication.
Conflicting changes for the same validator fail.

The publisher receives a canonical array on the same path and handles
gossip. HTTP 200 from the publisher makes the new entries visible to
GET and HEAD, ordered by validator index. A timeout or other status
returns 500 and leaves the local pool unchanged. The publisher may
already have broadcast the changes. Each snapshot starts with an empty
pool and holds up to 1,024 validators. An unavailable checkpoint, busy
writer or insufficient pool capacity returns 503. Submissions never
modify the checkpoint.

### Voluntary exit submission

`--exit-publisher-port PORT` enables
[POST /eth/v1/beacon/pool/voluntary_exits](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/voluntary_exits.yaml)
with a trusted Beacon API publisher on IPv4 loopback for the same chain.
By default POST returns 405. The flag conflicts with `--pool-voluntary-exits`.
Any local non-browser process can submit a signed exit when enabled.
**An included exit permanently ends this validator's participation.**

Each request carries one JSON object up to 16 KiB with a `signature`
and a `message` containing decimal strings `epoch` and `validator_index`.
The server requires a current-epoch checkpoint from Phase 0 through
Heze. It [checks](../src/rules_slashings.inc) the requested epoch,
active period, exit eligibility, pending partial withdrawals from
Electra and signature domain. Invalid exits return 400.

Following [Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/beacon/pool.rs#L210-L256),
only the first valid exit per validator goes to the publisher for
gossip. The publisher receives a canonical JSON object on the same
path. HTTP 200 makes the exit visible to GET and HEAD in validator
index order. Other responses or timeouts return 500 and allow retry,
even if the publisher already broadcast the exit. Each snapshot starts
with an empty pool and holds up to 1,024 exits. An unavailable checkpoint,
busy writer or full pool returns 503. Publication leaves the checkpoint
unchanged.

### Committee attestations

Pass `--pool-attestations FILE` with an SSZ list of `Attestation` objects, including the variable-length list offset table. Use the inner attestation from each signed aggregate. Each record must match the checkpoint slot, latest block root, justified source and epoch boundary target. A missed slot can retain the preceding head. Before Electra, `data.index` selects the committee. From Electra onward, set exactly one committee bit and use `data.index = 0`. The static server cannot establish a Full payload vote for Gloas or Heze.

The server verifies each BLS signature against the assigned committee before combining disjoint participants. It rejects overlapping votes within a committee and verifies the combined signature again. The pool GET returns the original signed records in versioned JSON, including when the execution head is optimistic.

The [aggregate GET](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/aggregate_attestation.v2.yaml) requires `attestation_data_root`, `slot` and `committee_index`. Use the SSZ hash tree root of the 128-byte `AttestationData` container. Missing or malformed parameters return 400. A missing match returns 404. A matching optimistic head returns 503, which includes all static post-Merge checkpoints. A successful response carries `Eth-Consensus-Version` and either versioned JSON or the aggregate's SSZ bytes. These are historical queries and do not participate in gossip.

The [regression test](../tests/rest_attestations.py) uses pinned networking vectors from Phase 0 through Heze. It compares pre-Merge aggregates to independent signed SSZ, checks committee separation in Fulu and swaps signatures between voters to ensure each input is verified.

```sh
python3 -B tests/rest_attestations.py build ../eth-cl-refs/vectors/tests
```

### Sync committee contributions

Use `--pool-sync-messages FILE` on an Altair through Heze checkpoint. Supply an uncompressed SSZ list of `SyncCommitteeMessage` records, each 144 bytes. The same 1 MiB, 1,024-record and static snapshot limits apply. The server accepts at most one signed message per validator at the checkpoint slot, targeting its latest block root. The block can predate a missed slot. The slot determines the signing domain and the following slot determines the sync committee. The server verifies membership and each signature, counts each assigned position in its own subcommittee and checks each resulting aggregate before listening.

The [contribution GET](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/sync_committee_contribution.yaml) requires `slot`, `subcommittee_index` (0–3) and `beacon_block_root`. Malformed queries return 400. A missing pool, empty subcommittee or different slot or root returns 404. A matching optimistic head returns 503, including static post-Merge checkpoints. Successful responses contain a single JSON `data` object with the participation bitvector and aggregate signature. The pool can also use acknowledged submissions in place of a file.

The [networking regression](../tests/rest_sync_contribution.py) uses the signed block at 126 and the missed slot at 127 to check committee rotation on each supported fork. It compares the Altair result against the contribution inside an independent signed proof and tests altered signatures, duplicates, invalid membership and query errors. The JSON response and 406 for SSZ follow [Rattle's serving tests](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/beacon_api/src/tests/serving.rs#L822-L831). The subcommittee bounds follow [Teku's handler](https://github.com/Consensys/teku/blob/92c457ef9cc8d7b69fe86fa72267c4504f981769/data/beaconrestapi/src/main/java/tech/pegasys/teku/beaconrestapi/handlers/v1/validator/GetSyncCommitteeContribution.java#L75-L91).

```sh
python3 -B tests/rest_sync_contribution.py build ../eth-cl-refs/vectors/tests
```

### Sync committee message submission

Use `--sync-publisher-port PORT` to enable
[POST /eth/v1/beacon/pool/sync_committees](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/pool/sync_committees.yaml).
This conflicts with `--pool-sync-messages`. Without a publisher the route
returns 501. Use a trusted, same-network Beacon API service on IPv4
loopback that publishes each message on every assigned subnet. Any local
non-browser process can submit signed messages. The C++ server forwards
only verified rows to the same path and requires HTTP 200. It cannot
independently confirm propagation.

Send a JSON array of up to 512 messages within 256 KiB. The checkpoint
must be current, non-optimistic and between Altair and Heze. A stale
checkpoint or a busy publisher returns 503. Each row must match the
checkpoint slot, latest block root and committee selected by the next
slot. The server verifies each signature independently and checks the
resulting aggregate for each populated subnet.

Following [Lighthouse's handler](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/sync_committees.rs#L181-L295),
exact repeats succeed without repeat publication. For a mixed batch,
valid new rows still go to the publisher and HTTP 400 lists invalid
rows by zero-based index. Malformed JSON or duplicate fields reject
the whole request. A publisher failure returns 500 and leaves local
contributions unchanged. The external publisher may have processed a
subset. Accepted contributions belong to this checkpoint and disappear
on restart or snapshot replacement.

### Signed sync contribution submission

[POST /eth/v1/validator/contribution_and_proofs](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/sync_committee_contribution_and_proof.yaml)
uses the same `--sync-publisher-port PORT`, snapshot requirements and
batch limits. Send an array of `SignedContributionAndProof` objects.
The checkpoint fixes the slot and block root. The next slot determines
subcommittee membership, including on the last slot of a sync period.

For each new contribution the server checks the aggregator's seat,
selection threshold and selection proof, the signature on the wrapper,
and the aggregate signature over the selected seats. At least one seat
must participate. Each repeated seat contributes its key to verification.
The [signed Altair regression](../tests/rest_sync_contribution.py) exercises
a missed slot at a period boundary and rejects a proof using old seats.

Following [Lighthouse's submission handler](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/sync_committees.rs#L309-L430),
the server skips exact repeats and contributions covered by a known
superset. A conflicting contribution from the same aggregator for the
same subnet returns an indexed error. Valid new rows in a mixed batch
still go to the loopback publisher. HTTP 200 from that service records
the accepted proofs for duplicate suppression until the snapshot changes.
A failed acknowledgment leaves them eligible for retry. The publisher
owns network propagation and block inclusion. Submitted proofs never
add individual votes to the contribution GET pool.

## Signed proposer preferences

Supply `--proposer-preferences preferences.ssz` alongside the trusted state. The file is an uncompressed SSZ list of [signed proposer preferences](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/proposer_preferences.yaml). Each Gloas or Heze record occupies 172 bytes. The list can be empty. Without an import the endpoint returns 404.

The server checks the entire file before listening. Each proposal must fall between the checkpoint slot and the end of its proposer lookahead, within the same fork. The checkpoint determines the proposer and the canonical shuffling dependent root for that slot, with the genesis block used when the preceding epoch boundary would underflow. Invalid signatures, duplicate slots and inconsistent records reject the import.

Use `slot` and `dependent_root` together or separately. Results arrive in ascending slot order. Both JSON and SSZ responses include `Eth-Consensus-Version`. Invalid or duplicate filters return 400. The filtering and content negotiation follow the [Nimbus](https://github.com/status-im/nimbus-eth2/blob/0608140f37b2abf9ac3a3bbc1d5579fc0904e019/beacon_chain/rpc/rest_beacon_api.nim) and [Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/http_api/src/lib.rs) handlers. The local snapshot uses the checkpoint slot as its time reference. It has no live gossip feed and cannot be combined with `--follow-source`.

```sh
curl -fsS 'http://127.0.0.1:5052/eth/v1/beacon/proposer_preferences?slot=8'
python3 -B tests/rest_preferences.py build/beacon-rest ../eth-cl-refs/vectors/tests
```

The [HTTP test](../tests/rest_preferences.py) uses the pinned Gloas and Heze minimal gossip fixtures for proposals at slots 1 and 8. It checks both response encodings, the two filters, concurrent reads and rejection of malformed and altered imports.

## Builders

From Gloas, POST to [builders](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/builders.yaml) with optional `ids` and `statuses` arrays. An omitted body selects all builders. IDs use builder indices or public keys with the same limits and key widths as validator records. Results are streamed as JSON. A builder with a scheduled withdrawal epoch is `exited`. Otherwise a deposit epoch strictly before the finalized checkpoint epoch marks the builder `active`. All other builders are `pending`.

```sh
curl -fsS -H 'Content-Type: application/json' --data '{"statuses":["active"]}' \
    http://127.0.0.1:5052/eth/v1/beacon/states/head/builders
```

## Pending queues

The validator queues are available from Electra and the builder queues from Gloas. JSON responses stream in state order and include `version`, `execution_optimistic`, `finalized` and `data`. Use `Accept: application/octet-stream` for each SSZ list. An empty list has a zero-byte SSZ encoding. Both formats include `Eth-Consensus-Version`.

- [Pending deposits](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/pending_deposits.yaml) retain the execution request's 48-byte key, withdrawal credentials and 96-byte signature even on Izar. A queued deposit alone does not imply registration or activation.
- [Pending partial withdrawals](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/pending_partial_withdrawals.yaml) include `validator_index`, `amount` in gwei and `withdrawable_epoch`.
- [Pending consolidations](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/pending_consolidations.yaml) include `source_index` and `target_index`.
- [Builder pending withdrawals](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/builder_pending_withdrawals.yaml) include `fee_recipient`, `amount` in gwei and `builder_index`.
- [Builder pending payments](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/builder_pending_payments.yaml) include `weight`, the nested `withdrawal` record and `proposer_index`. The fixed vector contains two epochs of slots and preserves empty entries.

## Committees and read-only duties

The [committees endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/committee.yaml) defaults to the entire checkpoint epoch. Combine the optional decimal `epoch`, `slot` and `index` filters in any order. An index alone selects that committee at every slot. Select the following epoch with `epoch` when its assignments are known. A `slot` must belong to the selected epoch. The server returns 400 for duplicate or unknown filters, unavailable epochs, mismatched slots or an index outside the per-slot committee count.

The [sync committees endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/sync_committees.yaml) defaults to the current sync period. Pass `epoch` to select any epoch in the current or following period. The `validators` list preserves repeated positions, and `validator_aggregates` contains four consecutive subcommittees. The endpoint returns 400 for other periods and for Phase 0 or Izar, which lack these committees.

[Sync duties](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/duties/sync.yaml) accept a JSON array of 1–8,192 validator index strings up to 256 KiB. They use the same epoch range as the sync committee endpoint. The response includes `execution_optimistic` and `data`. Each participating validator appears once with every assigned position in `validator_sync_committee_indices`. Repeated requests for one index within the array yield one row. Validators outside the committee are omitted.

```sh
# For an Altair through Heze state with epoch 0 in its current sync period
curl -fsS -H 'Content-Type: application/json' --data '["10","27"]' \
    http://127.0.0.1:5052/eth/v1/validator/duties/sync/0
```

The [proposer lookahead](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/proposer_lookahead.yaml) contains the complete state vector starting at the checkpoint epoch's first slot. With the standard one-epoch lookahead the vector covers the current and following epochs. The response includes `Eth-Consensus-Version` with either decimal strings under JSON `data` or little-endian uint64 indices for `Accept: application/octet-stream`. Earlier forks than Fulu return 400.

[Proposer duties V2](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/duties/proposer.v2.yaml) use the last block before the epoch preceding the requested epoch. For next-epoch duties this is the same root as V1 uses for the current epoch. The server checks every validator index in the lookahead before listening. It returns 400 for next-epoch requests before Fulu, for a transition into Izar that rebuilds the validator registry and for an unsupported fork.

The server computes the checkpoint epoch's attester assignments at startup. It also indexes the following epoch when the state determines the shuffle and membership. A pre-Izar checkpoint cannot predict the first Izar assignments. It indexes each validator's position in the shuffled committees. Proposer and attester responses use the state's execution optimism flag. Keys are 48-byte BLS public keys through Heze and 40-byte post-quantum keys on Izar. The attester dependent root comes from the last block before the epoch preceding the requested one. Both anchor calculations use the genesis block root on underflow.

```sh
# Examples for a checkpoint in epoch 241 with 32 slots per epoch
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/states/head/proposer_lookahead
curl -fsS 'http://127.0.0.1:5052/eth/v1/beacon/states/head/committees?epoch=241&slot=7712&index=0'
curl -fsS http://127.0.0.1:5052/eth/v1/validator/duties/proposer/241
curl -fsS -H 'Content-Type: application/json' --data '["10","27"]' \
    http://127.0.0.1:5052/eth/v1/validator/duties/attester/241
```

Attester POST requests require `Content-Length` and `application/json`. They accept 1–2,048 indices and at most 65,536 bytes. Duplicate indices return one assignment. Validators without a duty are omitted. Invalid indices and unavailable epochs return 400. The service never signs, updates the checkpoint or publishes data.

### Validator liveness

The [liveness endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/liveness.yaml) accepts the checkpoint epoch and, after epoch zero, the preceding epoch. POST a JSON array of 1–2,048 decimal validator index strings with `Content-Length` and `Content-Type: application/json`. A body over 65,536 bytes returns 413. Invalid indices, counts and epochs return 400. The JSON `data` array preserves order and duplicates. Each row contains an `index` string and an `is_live` boolean.

```sh
# With a checkpoint in epoch 241
curl -fsS -H 'Content-Type: application/json' --data '["27","10","27"]' \
    http://127.0.0.1:5052/eth/v1/validator/liveness/240
```

The server records activity once at startup. In Phase 0 it maps each set aggregation bit in the epoch's pending attestations to a validator using that vote's slot and committee index. From Altair onward any nonzero participation flags for the epoch count. On every fork it also counts a proposal in that epoch if the server verified the non-genesis signed block through `--block` or replayed it on the selected archive branch. A scheduled duty, unsigned checkpoint header or missed slot adds no evidence.

This fixed snapshot has no gossip feed and does not count sync committee messages. The checkpoint can predate later activity or omit votes that earned no flags. **A false result cannot establish that a validator is offline or that it is safe to start another signer.**

### Block rewards

The [block rewards endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/rewards/blocks.yaml) needs [verified block history](#verified-block-history). A signed block and its post-state alone cannot establish which votes were already counted. During replay the transition records the proposer payments for each newly credited attestation, sync aggregate and slashing. It publishes the breakdown only after the signature and state root pass. The server retains it only on the verified branch and rechecks the corresponding block file before replying.

```sh
curl -fsS http://127.0.0.1:5052/eth/v1/beacon/rewards/blocks/head
```

The total counts the proposer's consensus income from the four components. It excludes execution fees and amounts the proposer independently earned as a committee member. The sync component is zero in Izar. Phase 0 pays inclusion rewards during epoch processing and returns 400 here. Unknown blocks, the initial checkpoint and snapshots without a replayed parent state return 404. A missing or changed file after startup returns 503.

```sh
make -j6 test-block-rewards REWARD_VECTORS=../eth-cl-refs/vectors/tests
python3 -B tests/rest_block_rewards.py build ../eth-cl-refs/devnet --orb ../eth-cl-refs/orb-devnet-1
```

The HTTP test checks 39 signed Fulu and Gloas blocks and 22 signed Izar blocks. It compares component sums against proposer balance changes after accounting for sync committee seats. These public captures have no slashings.

The [native checks](../tests/block_rewards.cpp) reuse 29 official minimal cases from Phase 0, Altair, Fulu, Gloas and Izar. They compare the final SSZ with the official post-state and exercise proposer self-slashing, overlapping slashing evidence, duplicate attestations and partial sync participation. Additional negative checks cover a changed signature or state commitment and stale income after a failed apply. These checks do not increase the official conformance count.

### Attestation rewards

The [attestation rewards API](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/rewards/attestations.yaml) accepts a JSON array of validator indices or public keys. Request epoch `e` using a checkpoint at exactly `(e + 2) * SLOTS_PER_EPOCH - 1`. Other epochs return 404. For example, a 32-slot chain at slot 63 can answer for epoch zero.

```sh
curl -fsS -H 'Content-Type: application/json' -d '["0","1"]' \
  http://127.0.0.1:5052/eth/v1/beacon/rewards/attestations/0
```

An empty body or `[]` requests all eligible validators. An explicit list may contain up to 2,048 unique strings. The server omits unknown validators, merges aliases, includes zero rows for known ineligible indices and streams results in index order. `total_rewards` gives signed Gwei deltas for source, target, head and inactivity. Phase 0 also reports attester inclusion income without proposer earnings. `ideal_rewards` gives the unscaled reward at every effective balance increment through the fork maximum. Izar scales actual Orbit votes according to the attesting set.

The first valid query decodes a private copy of the checkpoint and runs justification and inactivity updates. Later queries share the computed reward components. Retaining the four post-Altair reward and penalty pairs plus eligibility takes about 65 bytes per registered validator, in addition to the checkpoint. The original state bytes and finality fields stay unchanged.

### Sync committee rewards

[Sync committee rewards](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/rewards/sync_committee.yaml) are available from Altair through Heze. Supply a signed block with `--block` or use a verified archive. The standalone loader checks both the proposer signature and the sync aggregate against the previous slot's block root. During verified archive replay, the server keeps the reward per seat for each epoch and the ordered validator indices and public keys for each sync committee period. A historical query uses the committee and rate at the requested block, including repeated seats. Missed slots and unavailable blocks return 404. Phase 0 and Izar lack sync committees and return 400.

```sh
curl -fsS -X POST http://127.0.0.1:5052/eth/v1/beacon/rewards/sync_committee/head
curl -fsS -H 'Content-Type: application/json' --data '["10","27"]' \
    http://127.0.0.1:5052/eth/v1/beacon/rewards/sync_committee/38
```

Omit the body or POST an empty JSON array for every committee member. Otherwise send up to 2,048 unique decimal index strings or 48-byte public keys in at most 256 KiB. Unknown and nonmember IDs yield no rows. Responses contain one row per validator in ascending index order. Following [Rattle's calculation](https://github.com/jiayaoqijia/eth-cl-rattle/blob/32df904beb911d11afec18de716c78ba67abca05/crates/transition/src/income.rs), each signed seat earns the participant reward and each missed seat incurs the same penalty. The signed `reward` in gwei sums those amounts across repeated seats. It excludes the separate proposer bonus and reports the scheduled penalty even if a validator's balance would reach zero.

### Historical attestation data

The [attestation data endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/attestation_data.yaml) requires `slot` equal to the checkpoint slot. The optional `committee_index` defaults to zero. Unknown, duplicate or invalid parameters and out-of-range committee indices return 400. For a nonoptimistic state, the response uses the checkpoint's latest block root, current justified checkpoint and epoch boundary root. It retains the previous head across skipped slots. Request `application/octet-stream` for the 128-byte SSZ `AttestationData` container.

```sh
# Offline example for a pre-merge checkpoint at slot 8
curl -fsS 'http://127.0.0.1:5052/eth/v1/validator/attestation_data?slot=8&committee_index=0'
```

The pinned API requires 503 on optimistic heads. This includes post-Merge anchors, consensus-only replay and an ePBS head with an unresolved terminal bid, even if its parent passed local execution checks. A supplied signed block does not establish execution validity. The server does not infer a Gloas payload availability vote from a bid. Inconsistent checkpoint head or target information also returns 503. This endpoint is for historical testing only. The optional follower tracks verified checkpoint changes without running live fork choice.

### Payload attestation data

The [payload attestation data endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/payload_attestation_data.yaml) requires one `slot` query parameter equal to the checkpoint slot. The checkpoint must be in the current wall-clock slot. A stale or future checkpoint returns 503. If the state has advanced through a missed slot, the server returns 204 with no body. A block with no local observation returns 503. [Gloas permits PTC votes on optimistic heads](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/optimistic-sync.md#payload-attestations) because they record timeliness and data availability.

Supply one trusted local observation at startup. This option requires a static Gloas or Heze post-block checkpoint and conflicts with `--follow-source`.

```sh
build/beacon-rest --config "$CONFIG" --state-root "$STATE_ROOT" \
    --ptc-observation "$SLOT" "$BLOCK_ROOT" "$SIGNED_ENVELOPE" "$ARRIVAL_MS" \
    "$OBSERVED_MS" "$AVAILABILITY" "$POST_STATE"
curl -fsS "http://127.0.0.1:5052/eth/v1/validator/payload_attestation_data?slot=$SLOT"
```

Measure both times in milliseconds from the start of the slot. Use `available` or `unavailable` for the local blob sampling result. Supply `none none` in place of the envelope file and arrival time only if the local observer saw no envelope by the attestation deadline. The server trusts the observation times, absence report and sampling result. It rejects a different slot or head, a future observation and an unavailable result for a block without blobs. Every supplied envelope must pass signature, bid, parent, timestamp, withdrawals and execution block hash checks, including when it arrived late.

The server uses the [PTC timing rules](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/gloas/validator.md#payload-timeliness-attestation). Only an envelope observed strictly before the payload deadline counts as present. An early observation requires both flags to be true. A negative result requires the exact payload attestation deadline. The response has `Eth-Consensus-Version` and either versioned JSON or the 42-byte SSZ `PayloadAttestationData`. The endpoint neither signs nor broadcasts votes. Signed pool entries and archived envelopes alone cannot establish local observation times.

Run `python3 -B tests/rest_payload_attestation.py build ../eth-cl-refs/vectors/tests` for signed Gloas and Heze pools, synthetic current and missed slots, and malformed observations. The `--replay-fork` checks in [tests/rest.py](../tests/rest.py) also import the captured Gloas signed envelope at both sides of the payload deadline.

### Payload timeliness committees

The [state PTC endpoint](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/ptc.yaml) defaults to the checkpoint slot. Use `slot` to select an assignment from the previous epoch through the state's `MIN_SEED_LOOKAHEAD` horizon. Requests before Gloas or across the Izar change in committee size return 400. JSON preserves all seats, including repeated indices. For SSZ request `application/octet-stream` to receive the little-endian uint64 slot followed by the ordered validator indices.

[PTC duties](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/duties/ptc.yaml) accept 1–8,192 unique index strings in a JSON array of at most 256 KiB. Each participating validator appears once. The dependent root uses the same rule as attester duties except in the Gloas activation epoch, when it refers to the last block before the fork. Both rules use the genesis block root on underflow.

```sh
curl -fsS 'http://127.0.0.1:5052/eth/v1/beacon/states/head/ptc?slot=7730'
curl -fsS -H 'Content-Type: application/json' --data '["10","27"]' \
    http://127.0.0.1:5052/eth/v1/validator/duties/ptc/241
```

## Tests

Run `make test-rest-fork` for the pinned Beacon API methods and node schemas, signed Fulu slots 1–15 and Gloas slots 16–39. Add `REST_FORK_ORB=../eth-cl-refs/orb-devnet-1` for the public Izar archive through slot 135. The [tests](../tests/rest_fork.py) check parent links, signed execution commitments, missed slots, the skipped bid at 133, payload committee seats, weight samples, checkpoint roots and rejected anchor proofs.

Run `python3 -B tests/rest_fulu_columns.py build --vectors ../eth-cl-refs/vectors/tests` to replay the two signed blocks from the minimal Fulu `on_block_peerdas__ok` fixture. The test supplies only parity columns 64–127 at slot 2, compares both reconstructed blobs to the original systematic cells and checks the exact JSON and SSZ sidecars. It also checks missing custody at slot 1 and rejects altered headers, signatures, commitments, branches, cells and proofs before serving.

[The reward fixtures](../tests/rewards_vectors.py) check every validator in two Phase 0 cases and an Altair inactivity leak. They use official state commitments, subtract Phase 0 proposer earnings and check component amounts. [The HTTP tests](../tests/rest_rewards.py) verify ideal and actual rows on Fulu, Gloas and Izar against participation data and balance changes, including filtered, streamed and concurrent responses.

```sh
python3 -B tests/rewards_vectors.py build ../eth-cl-refs
python3 -B tests/rest_rewards.py build ../eth-cl-refs/devnet --orb ../eth-cl-refs/orb-devnet-1
```

Run `python3 -B tests/rest.py build CAPTURE` with the same Fulu-to-Gloas fixture as `tests/network.py`. The test verifies independently computed block-header roots, signed data, exact SSZ, validator fields, bulk filters, streamed JSON and SSZ balances and identities, RANDAO, startup rejection of wrong roots or signatures and parallel requests.

Add `--light build/light` to pass each returned bootstrap to the standalone light client and ensure it rejects a corrupted copy. With `--refs DIR`, the tests independently verify the committee and execution Merkle branches, compare seven genesis SSZ digests against the consensus-specs `light_client/data_collection` fixtures and check signed blocks from Altair through Heze.

Append an optional public [Orb snapshot](ORB-VALIDATOR.md) directory to check both duty roots, all proposers, every ordered committee, sampled duties and every attester's position against the public captures. Add `--refs DIR` to test the ten minimal `slots_1` genesis checkpoints from Phase 0 through Izar plus ten signed blocks, seven attestation fixtures spanning skipped slots, epoch boundaries and the Bellatrix execution transition, five nonempty pending queues, ten Gloas and Izar builder fixtures including nonempty payments and withdrawals, and an Altair checkpoint with distinct current and next sync committees. Sync committee reward tests compare all validator balances before and after signed Altair blocks with empty, half and full participation, separating the proposer bonus. With mainnet vectors installed, the same command checks the 512-seat half-participation reward fixture and duplicate positions on the 512-seat Altair `random_high_participation_with_duplicates` fixture. This directory must contain the pinned `consensus-specs` checkout and the extracted `vectors/tests` tree.

```sh
python3 -B tests/rest.py build CAPTURE build/public-orb --refs ../eth-cl-refs
```

Optionally append `--pending-7816 PATH` with the uncompressed Orb slot 7,816 state and the public Orb snapshot directory above. The test pins its state root, checks both Izar lookup encodings and verifies that the two deposit records encoded from JSON match the SSZ response and the corresponding bytes in the input state. If the signed block `7816.ssz` sits beside the state, the test also verifies its proposer signature and compares the included Izar attestations in JSON and SSZ against the raw block. No key files are needed.

Use `--orb-ptc DIR` and `--orb-next DIR` with the public captures from `tests/orb_ptc.py` and `tests/orb_next.py` to compare ordered seats, duties, committee members and dependent roots. These options are independent of the optional primary Orb snapshot. Add `--replay-fork` with `BUILD/beacon` available to verify the activation epoch's PTC dependent root and replay 39 Fulu-to-Gloas blocks in two ranges. This tests cross-fork responses, finality, recovered and pending envelopes, invalid anchors, corrupt files and changes after startup. Add `--archive-orb DIR` with the public Orb cache containing `cl/config.yaml`, `cl/genesis.ssz`, `blocks/` and `envelopes/` to replay through slot 135. These checks include missed slots 22 and 131–132, the skipped bid at 133 and a verified terminal payload. The test reconstructs signed envelope SSZ from the JSON response and compares Orb’s public slot 1 response when `payload1.json` is present. With `--refs`, the replay option also checks 12 period updates, 12 latest updates and 54 historical bootstraps against six upstream light client archives from Altair through Fulu. The test replays each selected branch through slot 89. With `--light`, each period uses an independently trusted bootstrap because the low participation fixture cannot advance the signing committee from period zero. The replay test also reconstructs the intermediate state of every fork’s two-block attestation fixture and checks that its signed child commits to the same block root. All tests use local snapshots and loopback requests.
