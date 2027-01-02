# eth-cl-cpp

A C++20 Ethereum consensus client for replaying signed beacon blocks and following one chain from a trusted checkpoint. The current release is experimental. Use it for testing and independent state comparisons. Keep production keys and duties on a mature client. The [experimental C++ attester](docs/ORB-VALIDATOR.md) is restricted to disposable Orb devnet 1 keys. See [measured results and limitations](docs/RESULTS.md).

The implementation covers Phase 0 through Izar for the [consensus-specs v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3) fixtures. It uses blst, hashtree, OpenSSL SHAKE256 and the C Keccak library from ethash. No Rust or Rattle toolchain is required.

## Build

Use a 64-bit little-endian machine, GCC 13 or Apple Clang with C++20, GNU Make, Git, curl, shasum, libcurl headers, OpenSSL 3 and zlib development headers. The fixture checks also use Python 3.9 or later, unzip and zstd. The first build fetches pinned versions of blst, hashtree, ethash, c-kzg-4844, libyaml and the nlohmann JSON header into `.deps`.

```sh
# Ubuntu
sudo apt-get install build-essential git curl libcurl4-openssl-dev libssl-dev libdigest-sha-perl zlib1g-dev python3 unzip zstd
# macOS with Xcode Command Line Tools
brew install openssl@3 python zstd
```

```sh
make -j6
make test
build/beacon --help
```

## Fast development checks

```sh
tools/dev.py
tools/dev.py minimal/izar/operations/block_header/pyspec_tests/invalid_parent_root
tools/dev.py --watch minimal/izar/operations/attestation
tools/dev.py unit journal
tools/dev.py --release enr peer-directory peer-cli discovery
tools/dev.py --release ethrex -j4
make -j6 test-changed
```

Both build profiles use sccache when available. After transferring source with preserved timestamps, use [`make RECOMPILE=1`](docs/DEVELOPMENT.md#rebuild-after-transferring-source) to check the inputs again. The [development build](docs/DEVELOPMENT.md) uses a separate directory and splits the transition rules. The default smoke test runs 118 Izar cases. Set `CL_VECTORS` or pass `--vectors` for a different path to the extracted tests. Run the full release checks before shipping.

Use [`beacon-peers`](docs/PEER-DIRECTORY.md) to verify signed bootnode lists, import Beacon API identities and select candidates for a specific fork. The [C++ discv5 client](docs/DISCOVERY.md) can query up to eight explicit signed seeds concurrently over UDP and retain authenticated discovery results. Pass selected IDs from that cache or signed ENRs to the [native libp2p requester](docs/LIBP2P.md) for checkpoint-to-checkpoint sync.

Two [public mainnet ranges](docs/results/mainnet-15985120-native.json) downloaded 96 signed blocks from two discovered libp2p peers. The second peer served both the finality proof and 32 blocks. The requester verified 5,504 sidecars from a [separate Beacon API](docs/RANGE-CLI.md#fetch-columns-from-a-beacon-api). Both checkpoints matched independent SSZ downloads. The [retention tool](docs/ARCHIVE-RETENTION.md) can export a replayable archive from a verified restart point while preserving the source.

A [public mainnet peer](docs/LIBP2P.md#peer-supplied-mainnet-columns)
supplied signed finality, four blocks and all 256 requested sidecars
through slot 15,985,696. One batched column request covered the four
slots. The output matched an independent checkpoint download. This
range did not check execution or follow the unfinalized head.

`range-sync --attested-head` can now replay through a
[sync committee's signed candidate](docs/RANGE-CLI.md#replay-a-signed-candidate-head).
On a [Hegotá 1 archive](docs/HEGOTA-1.md#signed-candidate-head), two
loopback peers supplied the proof and data. The C++ pair verified 285
blocks and executed 286 payloads. On [public mainnet](docs/LIBP2P.md#two-signed-rounds-on-live-mainnet-peers),
one process completed two rounds with disjoint peer sets. Starting at
16,001,248, it saved the finalized state at 16,001,312 and followed the
signed candidate to 16,001,378. It then resumed from the finalized file,
advanced finality to 16,001,344 and reached 16,001,410. Both finalized
states matched independent SSZ downloads. In a separate benchmark,
combining `--finality-rounds 2` with both outputs reduced requester CPU time
by [37.5% on two overlapping archive replays](docs/PERFORMANCE-COVERAGE.md#two-signed-candidate-rounds).
Continuous fork choice and mainnet execution sync remain open.

In a separate [stateless mainnet replay](docs/MAINNET-ENGINE.md), the
C++ client authenticated the beacon history between slots 15,985,600
and 15,985,728. Both eth-cpp execution backends verified the 125 linked
payloads and 40,028 transactions from cached witnesses. This leaves
the writable mainnet Engine and persistent execution state outstanding.

## Run

Start with a trusted SSZ state and a network config from an independent source. The default preset and fork schedule are for mainnet. Use a matching Ethereum `config.yaml` on other networks. The loader reads fork epochs, versions and blob and gas limit schedules. A custom network file needs to declare each active fork. Inputs ending in `.ssz_snappy` use raw Snappy. Saved states are uncompressed SSZ.

```sh
build/beacon state --config config.yaml start.ssz
build/beacon blocks --config config.yaml --threads 12 --quiet \
  --state-root "$TRUSTED_STATE_ROOT" --out after.ssz start.ssz blocks/*.ssz
build/beacon slots --config config.yaml --out skipped.ssz start.ssz "$TARGET_SLOT"
build/beacon follow --config config.yaml --source http://127.0.0.1:5052 \
  --state-root "$TRUSTED_STATE_ROOT" --out latest.ssz start.ssz --watch
```

- `state` computes the state and latest block roots. A trusted **state** root differs from a trusted **block** root.
- `blocks` consumes files in argument order. Use zero-padded slot names for glob expansion. Empty slots advance automatically. A gap above 8,192 slots requires an explicit `--max-gap`.
- `slots` assumes every intervening slot is empty. This is a state-transition tool.
- For `follow --by-root` or `beacon-rest --follow-source`, add up to three [alternate sources](docs/FOLLOW-PEERS.md) with `--fallback-source URL`. Alternates serve objects by root and never select the checkpoint.
- If a trusted checkpoint advanced through missed slots with a pending bid, use [`--post-block-state`](docs/MISSED-ANCHOR.md) to supply the latest signed block's post-state. Both follow and range sync reproduce the trusted checkpoint before accepting the next block.
- `follow --by-root` requests the finalized block by root, walks its parent roots back to the trusted checkpoint, then checks the signed transitions in ascending order. Use this when numeric lookups return competing branches. This mode requires block-by-root support. Its anonymous temporary file is capped at 4 GiB and 65,536 blocks per finalized range. Use [`--prefetch-ancestry 4`](docs/ORB-SIBLINGS.md#parallel-ancestry-requests) to overlap numeric hints while checking each expected parent root. Plain `--prefetch` selects the other, forward-only block download mode.
- With `--by-root`, use `--prefetch-envelopes 2` through `4` to overlap selected payload reads. Blocks and execution payloads are still checked in order. The default is serial. See [the signed Orb test](docs/RESULTS.md#fetching-signed-orb-envelopes).
- For a Fulu or later checkpoint, [`follow --require-columns .deps/c-kzg/src/trusted_setup.txt`](docs/COLUMN-SYNC.md#check-columns-during-follow) verifies 64 columns by block root before submitting each new blob-bearing Fulu payload or selected Gloas or later payload to the Engine. The Beacon API must serve the requested indices. Pass `--column-indices LIST` to choose 64 distinct indices from 0 through 127. The default is 0 through 63. With `--by-root`, add `--prefetch-columns 2` through `4` to overlap these downloads. See [the paired replay measurements](docs/RESULTS.md#fetching-signed-orb-columns).
- Add [`--verify-finality`](docs/SIGNED-FINALITY.md) to `follow --by-root` or `beacon-rest --follow-source` to require a sync committee supermajority proof from an authenticated Altair through Heze post-block state. Optionally fetch the proof separately with `--finality-source URL`.
- By default, `follow` fetches the source's finalized header and signed blocks over the Beacon REST API. Without `--watch` it stops at that header. It checks parent links, signatures and post-state roots, then writes a temporary file and renames it over the checkpoint. Restart from the last saved state after a failure. Numeric lookups can return a sibling of the latest verified block. The client ignores that off-branch candidate only before the target, requires an unbroken signed path and checks both finalized roots before publication.
- For a [shorter advance on Orb](docs/ORBIT.md#follow-and-restart), use `--by-root --state-root ROOT --finalized-slot N` with a single primary source. The source must report a canonical finalized block at exactly that slot. This mode trusts its finality claim. Add `--retry-envelopes` for bounded retries of missing parent envelopes.

### Trust and execution

Use [`beacon execution-target`](docs/ENGINE-CHECKPOINT.md#derive-a-mainnet-execution-target) to extract a finalized mainnet execution height and hash from a trusted state and a signed light client update. The execution archive must still obtain and validate the intervening history.

The checkpoint and network config are trusted local inputs. By default the source selects a canonical branch and asserts that its target is finalized. Signed finality mode verifies a sync committee proof for the target block and then checks the entire path back to the trusted anchor. Neither mode participates in live fork choice. A checkpoint can have a finalized epoch behind the source target.

Use `--payload-dir envelopes` with `blocks` to check signed envelopes from Gloas onward named by unpadded decimal slot, such as `envelopes/16.ssz`. The follower requests envelopes by block root. From Gloas onward, the follower records a missing terminal envelope as pending. The next verified block determines whether its parent bid was included. A missing included envelope stops the replay and preserves the previous checkpoint. The same checks apply after a restart.

The node independently derives the execution block hash for included payloads and checked envelopes. This covers the transactions and withdrawals tries, EIP-7685 requests and the fork-specific RLP header. Execution validity and state changes still require an execution client.

Add `--execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret /path/to/jwt.hex` to submit payloads to an execution client. The client exchanges capabilities at startup and requires the appropriate `engine_newPayload` version for each payload. Only `VALID` with the expected block hash is accepted. Use `build/beacon engine` with the same two flags to check authentication and list methods without submitting a payload. Add `--state-root ROOT CHECKPOINT.ssz` to [check the execution header and state availability](docs/ENGINE-CHECKPOINT.md) before following. Without an Engine the summary reports `engine unchecked`. The replay benchmark uses this consensus-only mode.

With a trusted `--state-root` and an execution endpoint, `--update-forkchoice` opts into sending one Engine fork-choice update after checking the complete range or new source target. This changes the execution client's canonical head. Use an isolated execution database. Safe follows locally established finality. If the checkpoint is outside the retained history, the last known finalized execution hash is retained, initially zero. In `follow`, a Gloas or later envelope becomes eligible for the canonical head only after a verified child references its payload. In `blocks` the supplied terminal envelope is part of the requested branch. A failed Engine response prevents checkpoint publication. An execution update and a local file rename are separate operations.

For a slow execution database commit, `--forkchoice-timeout-ms N` sets the [fork-choice deadline](docs/ENGINE-CHECKPOINT.md#waiting-for-a-fork-choice-update) from 1 to 300,000 ms. It requires `--update-forkchoice` and defaults to 45,000 ms. After a timeout, check the execution head before resuming. The client never retries the update automatically.

The fork-choice store, gossip validator, [data column builder](docs/BUILD-COLUMNS.md), [column recovery](docs/RECOVER-COLUMNS.md), KZG checks, light-client data collector and [request and response codec](docs/REQRESP.md) are available as C++ components. The codec checks 23 protocol IDs, fork contexts and the association between requests and response chunks. The HTTP follower can retrieve missing objects from [alternate sources](docs/FOLLOW-PEERS.md) by root. Continuous peer management, live gossip transport, independent branch sync, distributed availability sampling and production validator duties remain outside these commands.

### Serve a verified checkpoint

```sh
build/beacon-rest --config config.yaml --state-root "$TRUSTED_STATE_ROOT" --port 5052 start.ssz
```

The [Beacon API](docs/REST.md) serves an immutable checkpoint on IPv4 loopback, including attester and proposer duties for that epoch. Pass `--block signed-block.ssz` for the matching signed header and block. Other local users can read the snapshot. For continuous updates, [`--follow-source URL`](docs/REST.md#follow-finalized-checkpoints) replays signed blocks in the background. Each request sees a single verified checkpoint throughout its response. [Event streams](docs/REST.md#follow-events) announce head changes and local finalized checkpoints. [Optional Engine checks](docs/REST-ENGINE.md) validate new payloads before publication and leave fork choice unchanged.

The server routes [82 of 94 pinned operations](docs/BEACON-API-COVERAGE.md). Committee subscriptions require a configured loopback subnet service. [Proposer slashings](docs/REST.md#proposer-slashing-submission), [attester slashings](docs/REST.md#attester-slashing-submission), [BLS changes](docs/REST.md#bls-change-submission), [voluntary exits](docs/REST.md#voluntary-exit-submission), [sync committee messages](docs/REST.md#sync-committee-message-submission) and [signed contributions](docs/REST.md#signed-sync-contribution-submission) require a loopback publisher. Two [distributed validator selection routes](docs/REST.md#distributed-validator-selections) require opt-in loopback middleware. The middleware combines partial proofs and the server verifies every returned proof against the assigned validator's public key.

See the [archive guide](docs/ARCHIVE.md) to retain verified blocks and envelopes with `--archive-dir`. With `--require-columns`, both HTTP follow and [range sync](docs/RANGE-SYNC.md) also save checked sidecars in index order. The [range CLI](docs/RANGE-CLI.md) can serve these files alongside a [verified branch](docs/ARCHIVE-REQ.md) and request columns by block root before Engine submission. Its outbound C++ client supports TCP, Noise XX and Yamux or Mplex. A [loopback replay](docs/LIBP2P.md#checked-replays) verified 96 archived mainnet blocks and 5,312 sidecars across a restart. The [public tests](docs/LIBP2P.md#public-mainnet-observations) cover finalized ranges. Independent live head selection and mainnet execution sync remain open.

For forward block requests, add [`--range-peer PATH`](docs/RANGE-CLI.md#additional-forward-block-peers) to retry missing intervals across peers. With [`--envelope-peer PATH`](docs/RANGE-CLI.md#additional-envelope-peers), up to seven additional providers can supply missing execution payload envelopes by root.

Add [`--column-peer PATH`](docs/RANGE-CLI.md#additional-column-peers) to a socket requester to fill gaps from up to seven fallback providers. Each receives only the indices still missing. For descending block requests, [`--head-peer PATH`](docs/RANGE-CLI.md) also supports additional providers. The primary peer supplies envelopes unless you add envelope providers.

## Hegotá devnet 1 with eth-cpp

The [paired test](docs/HEGOTA-1.md) starts at genesis, crosses the Heze and Bogotá fork at slot 640 and checks 19 execution restarts through slot 2,624. For the last 1,824 slots native libp2p supplied the signed blocks, payload envelopes and all 116,224 data column sidecars. The finalized targets came from the public Beacon API.

## Orbit devnet 2

The [Orb 2 replay test](docs/ORBIT.md#orb-devnet-2-signed-replay)
checks signed Izar blocks and envelopes from genesis, runs eth-cpp,
restarts execution and repeats consensus verification from the archive.
A [public peer run](docs/ORBIT.md#public-orb-2-native-peer-replay)
then downloaded 32 more blocks through finalized slot 1,152 over
native libp2p. A second session reached 1,184 and recovered the finalized
execution hash from the archive. An [HTTP resume](docs/ORBIT.md#resume-orb-2-execution-from-a-snapshot)
reached 1,216, then 1,344. A [third native session](docs/results/orb-2-1376-native.json)
reached 1,376 with 32 blocks, 832 columns and 33 eth-cpp executions.
After another HTTP catch-up, [native sync to 1,504](docs/results/orb-2-1504-native.json)
matched the public state and both execution hashes after restart.
The [restart through finalized slot 4,000](docs/results/orb-2-4000-native.json)
used a [newly discovered public peer](docs/results/orb-2-4000-discovery.json).
It verified 64 signed blocks and 1,408 columns and ran 65 payloads in eth-cpp.
Live validator duties on Orb 2 remain unsupported.

## Replay Orbit devnet 1 with eth-cpp

The [native Orb run](docs/ORBIT.md#native-continuation-from-14784) used the
public peer's custody assignments for paired replay from 14,784 through 15,232.
Use [`--column-indices custody`](docs/RANGE-CLI.md#select-column-indices)
to derive indices from a signed node record.

The [public checkpoint test](docs/ORBIT.md#continuous-checkpoint-replay) starts at Orb slot 8,320 and compares 73 successive checkpoint states through slot 10,656 with public Beacon API digests. The [continuation](docs/ORBIT.md#orb-replay-through-slot-12064) adds 11 checkpoints through slot 12,064. Both segments support an independent replay with eth-cl-rattle. The [paired restart test](docs/ORBIT.md#four-more-paired-restarts-through-14784) covers another 39 ranges through slot 14,784 with eth-cpp and a separate Rattle replay.

The [orb-devnet-1 test](docs/ORBIT.md) checks a captured finalized prefix through beacon slot 192. A [second replay](docs/ORBIT.md#paired-replay-across-the-validator-deposit) checks slots 7,777–7,936 against a peer-synced eth-cpp snapshot. Build [eth-cpp with Orbit support](https://github.com/jiayaoqijia/eth-cpp/tree/442fe2544b7eeb82bfc03a1a47f07df913a71bf5) and use Python 3.9 or later and curl.

```sh
python3 tests/orbit_engine.py build/beacon ../eth-c++/build/eth-cpp --jobs 6
python3 tests/orbit_engine.py build/beacon ../eth-c++/build/eth-cpp --jobs 6 --offline
```

Use `--bogota-time SECONDS` on the beacon command to require Engine V6 from an explicit execution timestamp. Without this flag the pinned Orb profile negotiates V6 when available, with compatibility for its original V5 client. Other networks retain their existing version schedule. Historical replay supplies an empty inclusion list.

The runner starts a disposable authenticated Engine, replays the chain, updates fork choice, restarts eth-cpp and checks every canonical execution header. The older `tests/orbit.py` compares independent replays. The separate `tests/engine_peer.py` checks JWT negotiation on the bundled development chain.

The [paired column replay](docs/ORBIT.md#checking-orb-columns-from-slot-8384-through-8415) uses a Bogota-capable eth-cpp and public data from slots 8,384–8,415. Both HTTP follow and a local libp2p replay verified 1,792 sidecars. Withholding the last column list prevented the corresponding payload submission, checkpoint publication and fork-choice update. Restoring the list allowed both clients to reach the same checked state.

Use `--trace-payloads` with `blocks` or `follow` to print one line per locally checked payload. The fields after `payload` are beacon slot, execution height, block hash, parent hash, execution state root, transaction count and gas used. A complete replay also needs a successful exit status.

Use [`beacon-forks`](docs/BRANCH-REPLAY.md) to replay signed Deneb, Electra, Fulu, Gloas, Heze or Izar events in receipt order within one fork, including saved gossip packets, competing children, missed slots and skipped payloads. It checks the selected branch against trusted terminal block and state roots. It can verify [Deneb and Electra blob sidecars](docs/BRANCH-BLOB-GOSSIP.md) and saved Izar data columns, compute the safe execution hash from fast confirmation and update an isolated loopback Engine. [Batch mode](docs/BRANCH-BATCH.md) shares KZG initialization across independent offline runs.

Schedule up to 32 [`mesh_block`](docs/BRANCH-REPLAY.md#receiving-blocks-from-a-peer), [`mesh_aggregate`](docs/LIBP2P.md#receive-aggregates-over-gossipsub) and [`mesh_envelope`](docs/LIBP2P.md#receive-execution-payload-envelopes) events in total. One authenticated GossipSub v1.1 connection can deliver a proposal and its signed payload envelope in the same slot. The [Orb 2 loopback tests](docs/ORBIT.md#orb-2-gossipsub-and-execution) exercise Yamux and Mplex with eth-cpp. This experimental receiver closes after the last scheduled publication. It does not maintain a public mesh. Aggregate and envelope sessions require both terminal roots. Block observations without terminal roots are marked unverified.

## Test Orb duties without a key

```sh
python3 -B tests/orb_snapshot.py build/orb-validator build/public-orb
build/orb-validator audit build/public-orb/config.yaml
build/orb-validator probe build/public-orb/config.yaml
```

The [attester guide](docs/ORB-VALIDATOR.md) covers read-only checks, repeatable fixture tests, prerequisites for the separate signing process and limitations. The snapshot command needs a new directory. The probe checks a future slot and can miss a block if the public node falls behind. The [keyless missed-duty replay](docs/ORB-VALIDATOR.md#replay-a-validators-missed-duty) checks whether a particular validator can attest to an earlier Full head when a slot is skipped.

Use the [parallel offline checks](docs/ORB-TESTS.md) for repeated testing with saved public inputs and a local eth-cpp. The [inclusion check](docs/ORB-VALIDATOR.md#verify-inclusion-without-a-key) verifies an Izar vote against a public key, parent state and branch tip. Offline tests also cover [PTC voting](docs/PTC.md), [proposer attestation selection](docs/IZAR-POOL.md), [unsigned block assembly](docs/IZAR-PROPOSAL.md) and [Bogota execution payload construction](docs/BUILD-PAYLOAD.md). The [self-build path](docs/SELF-BUILD.md) connects the Engine to the [unsigned proposal CLI](docs/PROPOSAL-CLI.md).

The [signed sibling regression](docs/ORB-SIBLINGS.md) exercises both lookup modes on a real Orb fork. The [range peer](docs/RANGE-CLI.md) serves blocks by head and can serve [light client updates](docs/LIGHT-REQ.md) from a checked branch. Data availability tests cover [Engine blob retrieval](docs/GET-BLOBS.md), [column recovery from peer responses](docs/COLUMN-SYNC.md) and [recovery from mixed sources](docs/AVAILABILITY.md). The [deposit checker](docs/DEPOSIT-CHECK.md) replays a signed parent and child to verify the pending queue.

Use [`backfill`](docs/BACKFILL.md) to check historical payload envelopes before a trusted checkpoint. It reads saved files or [fetches a branch from a peer](docs/BACKFILL.md#fetch-a-historical-branch), follows canonical parent links in reverse, distinguishes skipped bids and reports which historical signatures the later registry can verify.

When fetching history, configure [additional backfill providers](docs/BACKFILL.md#use-additional-providers) separately for ancestry and envelopes. All attempts share the SSZ byte allowance.

## Verify light-client updates

```sh
build/light config.yaml "$GENESIS_VALIDATORS_ROOT" "$TRUSTED_BLOCK_ROOT" "$CURRENT_SLOT" \
  fulu:bootstrap.ssz fulu:update-1.ssz fulu:update-2.ssz
```

Izar removes sync committees. This program rejects Izar bootstraps and updates. Supply the wire fork of each SSZ `LightClientBootstrap` or full `LightClientUpdate` and a current slot from a trusted clock. The program checks the bootstrap against the trusted block root, verifies committee proofs and signatures, and prints separate finalized and optimistic heads. When a checkpoint corresponds to that finalized block, its printed state root can be used with `beacon --state-root`. The light client does not switch to forced finalization on timeout. Its inputs and trust anchor are independent of `beacon follow`.

Use [`light --beacon-json`](docs/LIGHT-JSON.md) for saved Beacon API responses. It accepts versioned bootstrap, full, finality and optimistic updates, including an array of consecutive full updates. The [Ethrex Sepolia test](tests/ethrex_light.py) verifies a Gloas checkpoint and both heads against pinned public fixtures.

Use [`light --source URL` or `light --ssz-source URL`](docs/LIGHT-JSON.md#sync-from-a-beacon-api) to check those responses directly from a Beacon API. Supply the same configuration, genesis validators root, trusted block root and current slot. With no extra actions the client fetches the bootstrap, committee updates, finality and optimistic heads.

Add [`--polls 8`](docs/LIGHT-JSON.md#follow-light-heads) to keep the verified store in memory for eight rounds. Both HTTP modes check the finality and optimistic responses each time and print a new pair only when a head changes.

Add [`--out checkpoint.ssz`](docs/LIGHT-JSON.md#save-a-verified-checkpoint) immediately after the URL to save the finalized post-block state. The source must expose that state by root. The client verifies the state against the selected light header before creating the file.

Use [`light --peer-enr ENR --genesis-block-root ROOT`](docs/LIGHT-REQ.md#sync-over-negotiated-streams) with a signed TCP peer or `light --stream-socket PATH` with a local peer or transport bridge. The C++ client negotiates each of the four light client methods and verifies the returned SSZ-snappy chunks against the same trust anchor and clock. State downloads require the HTTP interface.

## Replay a saved Rattle branch

```sh
python3 tools/export-store.py "$STORE"/states/"$START".state "$STORE"/blocks/"$END".block replay
build/beacon blocks --config config.yaml --payload-dir replay/envelopes \
  --out result.ssz replay/start.ssz replay/blocks/*.ssz
```

Set `START` and `END` to the zero-padded slot and block root used as the file stem. The exporter validates v1 record checksums and walks parent links from the chosen block to the anchor. It reads loose records only. For the public Hegota devnet 0 capture, add `--hegota-devnet-0` to the beacon command. This option requires that network's Heze version and epoch. It selects the older v1.7.0-beta.6 registration lengths and exit rules.

## Compare signed replay

See [250 signed mainnet blocks across consensus clients](docs/REPLAY-250.md)
for elapsed time, CPU time, peak memory and the checks on each output.

The [timings and raw samples](docs/RESULTS.md#comparing-client-commands-on-eight-cpus)
separate [single-block command latency](docs/RESULTS.md#signed-mainnet-block-15976033)
from replay of complete signed ranges. Each comparison checks the starting
checkpoint and final state and requires rejection of a substituted proposer
signature. The results cover offline replay. Public head sync and execution
use additional network and storage paths.

The [performance comparison](docs/PERFORMANCE-COVERAGE.md) includes CPU time,
peak memory, empty-slot commands, fork choice and areas without comparable
measurements. Separate tests compare [signed Sepolia light updates against
Ethrex](docs/RESULTS.md#signed-sepolia-updates-against-ethrex) and
[mainnet genesis registry requests against Rattle](docs/UPSTREAM-REST.md#compare-with-rattles-offline-server).
The scripts below verify the stored samples offline.

```sh
python3 -B tests/compare_mainnet.py
python3 -B tools/replay250/summary.py
python3 -B tests/compare_shuffle.py
python3 -B tests/compare_blob_batches.py
python3 -B tests/compare_metrics.py
python3 -B tests/compare_performance.py
python3 -B tests/compare_empty_slots.py
python3 -B tests/verify_ethrex_light.py
python3 -B tests/verify_registry_rest.py
```

## Reproduce the checks

```sh
tools/vectors.sh ../vectors
tools/extra-vectors.sh ../extra
JOBS=8 tools/check-all.sh build ../vectors/tests ../extra build/results
build/conformance ../vectors/tests minimal/gloas/operations
```

Choose a new results directory per run. Each invocation reports successes and failures. The runner rejects zero matching tests. It recognizes fixture-specific signature overrides and mock execution results. The beacon executable always requires the signatures specified by the active fork.

The combined run passed **97,952 cases** on both Mac ARM64 and Linux x86-64, including 96,365 release cases and 1,587 supplemental cases. Use `make -j4 sanitize` to build the C++ runners with AddressSanitizer and UndefinedBehaviorSanitizer and run the standalone tests.

To reproduce the separate client audit, fetch the 28 pinned reference checkouts and run these commands from the repository root.

```sh
tools/references.sh ../refs
python3 tools/check-clients.py build ../refs
build/reqresp ../refs
```

The [client audit](docs/CONFORMANCE.md#client-repositories) passed **76 grouped checks** and **32 Teku fork-choice scenarios**. It verified coverage of 665 selected SSZ files across 11 client repositories and all 19 paired JSON and SSZ examples from the pinned builder specification. The counts include expected rejections and test-only compatibility checks. They describe the imported fixtures and leave much of each upstream client's native test suite outside this run.

See [design and references](docs/DESIGN.md) for the implementation and test strategy. [NOTICE](NOTICE) describes the port from eth-cl-rattle. The source is licensed under [GPL-3.0-only](LICENSE).
