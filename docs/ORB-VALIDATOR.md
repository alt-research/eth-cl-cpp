# Orb devnet 1 C++ attester

This executable is specific to [Orb devnet 1](https://orb-devnet-1.ethpandaops.io/) and experimental Izar test keys. Use only disposable keys on this network. The process trusts the public beacon service for branch selection and execution validity. It does not use an execution wallet, send deposits or start another validator implementation.

## Reproduce without keys

From this repository, after `make`, choose a new snapshot directory. Capturing two consecutive public slots may take a minute.

```sh
p=build/public-orb
python3 -B tests/orb_snapshot.py build/orb-validator "$p"
build/orb-validator audit "$p/config.yaml"
build/orb-validator probe "$p/config.yaml"
python3 -B tests/orb_attester.py build/orb-validator "$p/config.yaml" "$p"
python3 -B tests/orb_probe.py build/orb-validator "$p/config.yaml" "$p"
```

The snapshot script checks the published configuration digest. It records only public inputs and runs both checks against them. To repeat the checks offline, append `--fixture "$p"` to each binary invocation. The attester mutation test needs an epoch with an assignment among the first 128 validators. If the capture reports zero sampled assignments, use a fresh directory in another epoch.

The audit verifies chain ID 708091751, fork versions, genesis time, genesis validators root, deposit contract, service health and the head state against its canonical header. It recomputes all committee members and their positions, every proposer, and the attester assignments requested for indices 0–127. It checks both duty anchors.

The vote probe downloads the parent state before the slot and polls the canonical head. When a child arrives it fetches the signed block and attestation data concurrently. The C++ state transition checks ancestry, the scheduled proposer, signatures and the post-state root. The vote must agree with this block, its justified source, epoch target and a locally derived committee. The probe uses a member of committee zero. It cannot sign or publish.

## Unsigned votes for skipped slots

The [fork-choice store](DESIGN.md#branches-and-gossip-validation) can prepare attestation data when the latest block predates the duty slot. To reproduce both checks with a [saved Orb prefix](ORBIT.md), run

```sh
make -j6 build/attestation-data-test
tools/check-orb.py --cache build/orb-devnet-1 --execution ../eth-c++/build/eth-cpp \
  --only attestation_data attestation_engine
```

Both checks reconstruct genesis, verify 32 signed Izar blocks and their envelopes through slot 34, and match nine prepared votes to attestation data in later signed blocks. These include votes for skipped slots 22 and 25, and votes prepared before and after the epoch boundary block at 32 arrived. The checks assume data availability.

The scripted check delays execution verdicts, requires three refusals on optimistic dependencies and rejects the last envelope. The block remains eligible with an empty payload. The second check sends every payload and head update to a disposable `eth-cpp`, requires `VALID` and checks the canonical execution chain again after restart. At slot 35 the two checks vote for the same block with different indices, zero for the rejected envelope and one for the validated envelope.

The public Orb attester uses the trusted Beacon node's [attestation data](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/attestation_data.yaml) for fork choice. At the three-second Gloas deadline, if the canonical head is still the preloaded parent, the client can prepare an index-one vote for a Full head one or two slots old. It verifies the signed envelope and recomputed execution block hash against the parent bid. It advances the state through the duty slot, derives the committee and both checkpoints, then requests a second matching vote and checks the canonical head again. The final node sync and head slots must agree. The node supplies execution validity and data availability. A changed branch, missing envelope or older Empty head leaves the duty unsigned.

### Replay a validator's missed duty

Use `orb-validator probe-duty CONFIG SLOT INDEX --fixture DIR` to check a particular public committee member with the same vote preparation code. It accepts only an offline fixture and has no access to a signing directory. It reports the vote slot, head slot, validator index, committee, payload index and attestation data root.

In the [slot 12949 capture](results/orb-missed-12949.json), signed block 12950 links directly to 12948. Validator 45221 held position 103 in committee 1. The earlier client required a same-slot block and could not prepare the older-head vote on that branch. A 43-block signed replay through 12993 covered every eligible inclusion slot through 12991. It found 127 of 128 committee members and no vote for 45221. After finality, a second replay through 12992 confirmed the same result using fresh finalized headers and 42 signed blocks.

The new [keyless regression](../tests/orb_missed_vote.py) reproduces the index-one data root from the parent state, the signed envelope and simulated Beacon responses. The child supplies the independent reference of 246 matching seats across two committees. The fixture hides that child from the vote preparation process. The test checks the actual assignment, 70 altered inputs, stale replies and a change from Full to Empty on the same block root. These are offline checks. They do not establish a live submission or the time at which the node selected that payload.

To reproduce, set `fixture` to a directory with the public files listed below, and `config` to the Orb configuration. Use the roots and file checksums in the capture. The Beacon service may prune historical data.

| File | Public Beacon API request under `/eth/` |
| --- | --- |
| `parent.json`, `child.json` | `v1/beacon/headers/{root}` for 12948 and 12950 |
| `parent.ssz` | `v2/debug/beacon/states/{parent_post_state_root}` |
| `12948-envelope.ssz` | `v1/beacon/execution_payload_envelopes/{beacon_block_root}` |
| `12950.ssz` | `v2/beacon/blocks/{child_root}` |

Request the SSZ files with `Accept: application/octet-stream`. Then run

```sh
build/orb-validator probe-history "$config" 12949 "$PARENT_STATE_ROOT" \
  "$fixture/parent.ssz" "$CHILD_ROOT" "$fixture/12950.ssz" \
  "$fixture/12948-envelope.ssz" --expect-data-root "$DATA_ROOT" > "$fixture/evidence.json"
python3 -B tests/orb_missed_vote.py build/orb-validator --config "$config" --fixture "$fixture"
```

The regular `orb_probe_empty` and `orb_probe_history` suites also compare unsigned duties against signed votes for two consecutive missed slots (131 and 132) and a missed epoch boundary (8416).

### Validator 45221 at slot 15862

The [public record](results/orb-included-15862.json) shows an attestation
from committee 0, position 74. The C++ verifier found the vote in
[block 15863](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/15863)
and checked its ancestry through slot 15864. After finalization the
verifier reused the saved public state at 15862 and fetched the signed
descendants by root from slot 15872. The first two blocks matched the
preliminary capture byte for byte. The public validator record showed
`active_ongoing` and `slashed=false`. This check covers one duty.

### Validator 45221 at slot 14773

The [public observer](ORB-OBSERVE.md) saw the same duty at heads 14723
and 14753. The assignment was committee 1, position 110. At head 14775
the C++ verifier found the signed vote in the
[next block at 14774](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/14774).
An independent download on a second GCP guest reproduced the same
validator, vote root, signature index 228, inclusion block and tip.
The [record](results/orb-included-14773.json) preserves the preliminary
capture from 15:17:36 UTC and the finalized replay. At head 14848 the
observer verified inclusion through finalized slot 14784. A second
guest checked the original three headers after finalization and replayed
11 signed descendants fetched by parent root. Blocks 14774 and 14775
matched the original bytes. The public validator record showed
`active_ongoing` and `slashed=false`. A separate [C++ replay with eth-cpp](ORBIT.md#four-more-paired-restarts-through-14784)
matched the vote's block and state roots, both original descendant blocks
and the public state at 14784. These observations cover one duty.

### Verify validator 45221 at slot 13441

The [public duty record](results/orb-included-13441.json) connects three observations on Orb devnet 1 on December 30, 2026.

1. At head 13418, the C++ next-epoch audit matched all 8,192 assignments across 64 committees. The assignment for index 45221 was committee 1, position 50, at slot 13441.
2. At 10:49:12 UTC the duty began. A separate keyless probe used the post-state of 13440, the signed block at 13441 and public attestation data. It computed an index-zero vote for the same slot.
3. [Block 13442](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/13442) contained three views for that slot. The matching aggregate included 231 validators. The C++ verifier found 45221 at zero-based signature index 230 after sorting by validator index. The vote data matched the probe. The [observer](ORB-OBSERVE.md) first verified inclusion through 13443.

At 11:08:22 UTC, fresh finalized headers and downloads through 13443 confirmed the signed single. The observer independently replayed through the finalized block at 13472. A third machine started from the [paired C++ checkpoint](ORBIT.md#continuing-from-13056-to-the-validator-duty) at 13440. It verified the same vote with 32 signed blocks and 32 signed envelopes from the paired archive. The pair separately checked the anchor envelope when resuming. The Beacon API supplied finality in all three checks.

The [offline test](../tests/orb_included_vote.py) needs the post-block state at 13440 and an [archive range](ARCHIVE.md) containing the signed blocks at 13441–13443 and the signed envelope at 13441. It reconstructs the public replies from the record, checks the unsigned duty without exposing future blocks to the probe, and regenerates the post-state at 13441. A separate committee calculation locates the signature in the signed child and recomputes the complete SSZ root of the signed single. A competing vote, a neighboring signature and the unsigned data root must each fail their respective checks.

```sh
python3 -B tests/orb_included_vote.py build --config "$config" \
  --anchor "$states/state-13440.ssz" --range "$range"
```

The public evidence identifies the vote and its inclusion delay of one slot. It cannot identify the process that transmitted it or establish rewards. The offline test uses no signing material and makes no network requests.

## Next-epoch attester duties

The `next` command checks planning one epoch ahead, using the attester duty comparison shared with the signer. It requests all eligible attesters for the next epoch and compares the validator index, public key, slot, committee, committee size, committees per slot and position. It checks every ordered committee independently and requires the [dependent root](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/duties/attester.yaml) to match the last block root before the **current** epoch. This is a point-in-time audit. A reorganization can change future assignments.

Use a recent public snapshot for capture while the service still serves its state. The last two commands repeat the audit and rejection cases offline. The new directory holds its own copy of the checked head and the next epoch's committee and duty responses.

```sh
build/orb-validator next "$p/config.yaml"
python3 -B tests/orb_next.py build/orb-validator "$p" --capture build/public-next
build/orb-validator next build/public-next/config.yaml --fixture build/public-next
python3 -B tests/orb_next.py build/orb-validator build/public-next
```

## Read-only payload timeliness committee checks

Use the public snapshot above to capture the two PTC responses in a new directory. The first two commands require the public beacon service. The last two run offline.

```sh
build/orb-validator ptc "$p/config.yaml"
python3 -B tests/orb_ptc.py build/orb-validator "$p" --capture build/public-ptc
build/orb-validator ptc build/public-ptc/config.yaml --fixture build/public-ptc
python3 -B tests/orb_ptc.py build/orb-validator build/public-ptc
```

The audit reads the current epoch's PTC window from the checked state. It compares all ordered seats for the head slot with the [state API](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/states/ptc.yaml). It requests [PTC duties](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/validator/duties/ptc.yaml) for all current attesters and checks the dependent root, validator indices, public keys and assigned slots. Repeated seats in one slot count as one validator duty. It independently recomputes the next epoch's ordered seats with the [Izar selection rule](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/beacon-chain.md#modified-compute_ptc). The current epoch's seats were selected earlier and can reflect different effective balances.

A successful result prints the head slot's validator indices in seat order and the epoch totals. This command checks assignments only. It makes no payload-availability decision and never signs or publishes a PTC vote.

## Inspect a public validator schedule

```sh
build/orb-validator schedule build/public-orb/config.yaml 10
build/orb-validator schedule build/public-orb/config.yaml 10 --fixture build/public-orb
```

Supply a registered validator index in canonical decimal. This command checks the Orb genesis, deposit network, sync status, canonical header and post-state before computing the schedule locally. It reads no keystore or journal. The JSON contains the validator public key, balance in gwei, eligibility and activation epochs, activation time in Unix seconds when known, and current and next epoch assignments. A null epoch is unscheduled. A null attestation means the validator has no assigned attestation that epoch. Each PTC seat is listed, including repeated assignments. These are predictions for a selected branch. A reorganization may change the schedule. No duties are submitted by this command.

Both `epochs` and `participation` report the epoch's `selection` object. Its `member` field is `core`, `orbit` or null. In the last case the validator has no attestation assignment, even if active. The same object reports the actual sizes of both groups and the number of eligible rotating candidates. An individual validator's next selection time cannot be inferred from the pool size.

The `participation` array reports raw SSZ flags and the timely source, target and head bits for the previous and current epochs. At genesis only the current epoch exists. A zero value can still change while attestations remain eligible for inclusion. Flags alone cannot prove that a particular vote appeared in a specific block.

## Audit a validator across epochs

```sh
build/inclusion CONFIG STATE STATE_ROOT INDEX --history BLOCK1 BLOCK2 ... \
  --genesis-root GENESIS_VALIDATORS_ROOT --pubkey PUBLIC_KEY --tip TERMINAL_BLOCK_ROOT
```

Start with a trusted Izar state at an epoch boundary. Supply every signed descendant in increasing order and an independently trusted terminal block root. The validator must already be in the registry. The verifier checks the public key, derives each epoch's assignment from its attesting set, and checks every signed transition. A gap spanning a whole unobserved epoch is rejected. If any transition or the tip check fails the command prints no history. Add `--payload-dir DIR` to verify signed envelopes. The offline command assumes execution validity and data availability.

Each row reports an epoch and one of five outcomes. An `unassigned` epoch has no duty. An `upcoming` slot is later than the supplied tip. A `pending` duty can still appear in a future block. An `included` vote carries the first matching signed block and data root on this branch. An `absent` result requires the entire eligibility window through the end of the following epoch, including a signed descendant covering any skipped final slot. This does not show who signed a vote or whether a local submission reached the pool.

## Verify inclusion without a key

The [public observer](ORB-OBSERVE.md) can follow one index without signing access. It reports preliminary inclusion and repeats the signed replay after finality. A missing API response leaves a duty unresolved.

An accepted HTTP submission does not prove inclusion. For an attestation voting for the block at its own slot, supply the public validator index, its 40-byte key and the slot. The example uses an unrelated public validator recorded on Orb.

```sh
tools/orb-inclusion.py --config build/public-orb/config.yaml \
  --slot 7813 --through 7816 --index 6140 \
  --pubkey 0xfaeff7ce16571813486ec0cc86593e120b103384a1276c78ad9ec003441a111ffb0d8aeb862e4283 \
  --out build/vote-7813
```

Use `--by-root` when numeric block responses are incomplete or competing siblings are visible. In this mode `--through` must identify a slot containing a canonical block. The driver requests that block by its checked header root, walks back by parent root and submits the resulting branch to the C++ verifier in forward order. If the provider has pruned the vote state, pass `--state-ssz FILE` with a saved public state. The verifier checks it against the freshly fetched header and downloads the children again. A later `--from-capture` check reuses these signed bytes and refreshes both headers.

The capture driver only makes GET requests to the public Orb Beacon API. It checks the pinned configuration, nonoptimistic canonical headers and their SSZ roots. Add `--finalized` to require the service to report both headers finalized. The public service is still the trust source for the branch. Historical state downloads may expire before the headers do. To check an earlier capture against fresh headers, repeat the command with `--from-capture build/vote-7813 --finalized` and choose a new output directory. The helper reads only SSZ from the old directory and repeats the C++ verification. The example found a vote from committee 0, position 4 at signature index 30 in slot 7,814. Another participant voted for the parent instead. That vote fails the same-slot head check.

The C++ program checks the state, genesis validators root, public key, signer set, committee bits, each signed block and the terminal block root. It prints evidence only after the entire branch succeeds. Capture searches at most 64 child slots and skips HTTP 404 responses. Parent linkage detects missing intermediates. Absence from a selected range is inconclusive. The saved `args.json` lists arguments for repeating the check with `build/inclusion` from inside the new directory. The capture excludes execution envelopes. To check them separately, pass the offline CLI an additional `--payload-dir DIR`.

```sh
python3 -B tests/inclusion.py build/inclusion --beacon build/beacon --cache build/orb-devnet-1
```

### Match the exact signed vote

When you have the SSZ hash tree root of a signed Izar `SingleAttestation`, add `--single-root 0x…` to `tools/orb-inclusion.py` or `build/inclusion`. Use the full object root, including the signature. The verifier reconstructs the single from the included aggregate, using the committee bits to locate the voter and the sorted validator indices to select its signature. It still checks the rest of the branch and any `--vote-head` constraint before printing evidence.

The capture driver saves the constraint in `args.json` and the matched root in `verified.txt`. Repeat the option when refreshing from a previous capture. Without it, the existing search matches by validator, slot and requested head. The [offline test](../tests/inclusion.py) independently computes the roots of two votes with the same attestation data and checks that swapping signatures, committees or validator indices fails.

### Check an entire attestation window

Use `--audit-window` to ask whether any attestation from a duty appears on the checked branch. By default the helper starts at the duty block's post-state. Choose a signed tip at or after the last slot of the following epoch, within 64 slots of the duty. For example, this checks a public member of committee zero at genesis.

```sh
tools/orb-inclusion.py --config build/orb-devnet-1/cl/config.yaml \
  --slot 0 --through 63 --index 12211 --audit-window --by-root --finalized \
  --pubkey 0x2a1b777aa0d335db8e2c15047b0c744c245a98aa7b28b067abd2ff0657f002ef211d1cb3bd0746e4 \
  --state-ssz build/orb-devnet-1/cl/genesis.ssz --out build/window-0
```

The C++ verifier checks the public key and committee assignment at the duty slot, verifies the signed transitions through the trusted tip and checks the key again. It includes votes for other heads. Neither `--vote-head` nor `--single-root` is allowed. A complete check writes `window.txt` and exits successfully for either answer. Read `window_included true` or `window_included false` from its first line. An incomplete branch or failed validation produces an error.

The example finds no included vote for position 1. The same fixture includes position 14 in block 3. A negative result applies only to this branch and duty. It cannot tell whether a validator signed or broadcast anything. The helper trusts the endpoint for canonical roots and finality and assumes execution validity and data availability.

### Compare participation in the same committee

Add `--committee-summary` to an `--audit-window` command to count distinct included seats in the validator's own committee. Both `tools/orb-inclusion.py` and `build/inclusion` accept this option. The example above produces the following additional line.

```text
committee_summary 0 position 1 assigned 128 included 93 absent 35
```

The verifier fixes committee membership at the duty slot. It scans the complete eligible window, including blocks after the first matching vote. Overlapping aggregates count once per seat. A vote for a different head still counts. The summary measures inclusion on the supplied branch. It cannot tell whether any absent validator signed or sent a vote, or whether a vote earned participation rewards. No result is printed until the complete branch and terminal root pass verification.

### Compare the REST liveness view

Use the [offline inclusion test](../tests/inclusion.py) to compare the C++ REST server with the actual participation bits in signed Orb aggregates.

```sh
python3 -B tests/inclusion.py build/inclusion --beacon build/beacon \
  --rest build/beacon-rest --cache ../eth-cl-refs/orb-devnet-1
```

From the checkpoint at 125, the test independently derives both committees at slots 126, 128, 131, 132 and 157. It compares all 1,280 assignments in order with the server and checks each seat against the previous epoch's liveness response at 158 or 160. The aggregates in this history earn participation flags. An included vote can miss a timeliness threshold on other histories. Liveness alone cannot identify an included vote or prove its absence.

### Reuse signed blocks from a local archive

Pass `--archive-range DIR` for each published [range directory](ARCHIVE.md#published-layout) in ascending order, together with `--by-root` and `--state-ssz FILE`. For example, the following Bash fragment extends a window audit with local files.

```sh
tools/orb-inclusion.py --config "$config" --index "$index" --pubkey "$pubkey" \
  --slot "$duty" --anchor-slot "$anchor" --through "$tip" --out "$evidence" \
  --by-root --finalized --audit-window --committee-summary \
  --state-ssz "$state" --archive-range "$first" --archive-range "$second"
```

The only network reads are the anchor and tip headers. The tip must have a signed block. Ranges must intersect the requested interval and cannot overlap. Use a new evidence directory for every attempt. The helper reads the relevant block files and the C++ client authenticates their signatures, transitions, parent links and terminal root. Range names select files. The audit makes no claim about the local archive's manifests, envelopes, execution status or data availability.

### Start an audit before the duty

If the duty block was missed or its debug state has been pruned, add `--anchor-slot N` to `--audit-window`. Choose a slot with a block and post-state at most 32 slots before the duty. The helper checks the canonical header at N, records it in `anchor.json` and downloads the state there. With `--state-ssz`, supply that checkpoint's saved state. For `--from-capture`, repeat the same anchor. The 64-slot limit on `--through` still counts from the duty. With `--finalized`, both the anchor and the terminal header must be finalized.

The offline `build/inclusion` command takes the same `--anchor-slot N` option with the trusted root of that post-state. Include every signed descendant in order, even those preceding the duty. A missing HTTP response alone cannot prove a skipped slot. When a signed child extends an older block across the duty, the verifier advances a copy of the preceding state to the duty slot, checks its root against the child's authenticated history and checks the validator's key and committee there. If the last eligible slot was missed, use a later signed descendant to close the window.

The [offline regression](../tests/inclusion.py) uses `--beacon` to derive the public slot 125 checkpoint from Orb genesis. It verifies a vote for missed duty 131 in block 133, absence for a different validator at missed duty 132 and the full 32-slot lookback at duty 157. For duty 126 the last eligible slot 159 was missed. The branch ending at 158 is incomplete and block 160 closes the window.

## Test-only signing

`build/orb-validator check CONFIG HOME` decrypts the provisioned test keystore, verifies deposit calldata and requires exclusive access to the matching [journals](JOURNAL.md). It reports registration, activation or a scheduled duty and exits. The C++ process reads these files under a private directory outside the checkout.

| Path | Purpose |
| --- | --- |
| `keys/orb1.json`, `secrets/orb1` | Encrypted test keystore and its password file |
| `keys/orb1.xmss-cache` | Matching height-20 tree cache |
| `address` | Nonzero withdrawal address in hexadecimal |
| `deposit.txt` | Last line contains 420 bytes of ABI calldata as hex |
| `data/` | Original exclusive lock, slashing and one-time leaf journals, then the C++ reservation receipt |

The test setup used the [pinned offline key generator](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05/bin/validator) for a fresh devnet identity. All active duty logic is C++. Do not copy or reset a signing directory. Never use an existing or production validator key. Verify the network, actual transaction destination and value separately from the calldata check.

`build/orb-validator run CONFIG HOME` holds the journal lock and monitors registration. Once eligible, it requests the validator's assignment and checks it locally. The client prepares its next epoch near the boundary. It verifies the assigned committee and index for a same-slot block or a [confirmed earlier Full head](#unsigned-votes-for-skipped-slots). Preparation stops at six seconds into the slot. The signer durably reserves one leaf and the vote before signing. The SSZ list of one single attestation goes to the public v2 attestation pool with a deadline at slot end. An ambiguous submission consumes the reservation. It is never signed again.

The client allows up to three attempts to obtain a matching unsigned vote when the service returns a different slot, target epoch, payload index or block root. Each retry waits 200 ms within the original six-second deadline. It keeps the selected head fixed and rechecks every field. An older Full head requires one additional confirmation without retries. Invalid source or target roots, malformed attestation data and exhausted retries skip the duty before any reservation. Signing and submission never retry. The [probe tests](../tests/orb_probe.py) use an optional second and third JSON reply to check recovery, rejection and the attempt bound.

After registration, append `--expected-index INDEX` to `check` or `run` to require the on-chain public key at that index. A missing key, duplicate key or index mismatch stops the process. The identity and withdrawal address checks still apply. Run only one signer and keep the original journals.

The watcher retries a temporary Beacon API outage during startup or schedule reads after 2, 4, 8, 16, 32 and then 64 seconds between attempts. A successful read resets the delay. One-shot checks still fail immediately. A missed slot or unavailable data during a duty skips that attempt. Stale schedules cannot cause a second attempt in the same process. Inconsistent identity, state or journal records remain fatal. `make test-orb-watch` exercises these cases with a synthetic clock, including a restart at the penultimate slot of an epoch.

On Orb the Gloas attestation-data request carries only the slot. The assigned committee goes into the single attestation. The signer logs the signed SSZ `single_root` before submission so an operator can check that exact vote with `--single-root` even if the HTTP response is lost. A successful submission log includes elapsed milliseconds from slot start. Only a verified on-chain attestation establishes inclusion.

The process needs a synchronized clock and a reachable, responsive public endpoint. It provides no independent peer sync, proposal, builder, payload-timeliness committee or high-availability service. The public endpoint may refuse submissions.

## Results on December 29, 2026

- At slot 7,730 the C++ audit matched all 64 committees, 8,192 positions, 32 proposers and the sampled assignment. The following signed block and vote at slot 7,731 passed the offline probe.
- From head slots 7,730, 7,838 and 7,845, the lookahead checks matched all 64 committees and 8,192 attester assignments in epochs 242, 245 and 246 respectively. Release and sanitizer builds rejected 22 altered lookahead inputs on a Mac.
- At slots 7,730 and 7,814, the public service matched all 32 ordered PTC seats for each head and 1,024 distinct validator duties among 8,192 candidates per epoch. The C++ selection matched all 1,024 next-epoch seats in each state. The saved slot-7,730 test rejected 19 altered inputs.
- The Linux x86-64 VM and macOS ARM64 rejected 47 altered duty inputs and 54 altered vote inputs on public captures. The same tests ran with AddressSanitizer and UndefinedBehaviorSanitizer on macOS.
- [Three live unsigned probes](results/orb-live.txt) at slots 7,706, 7,708 and 7,710 finished 2.782, 2.974 and 4.898 seconds into their slots. An earlier attempt skipped a missing or changed head. The elapsed figures exclude prefetch and any signing or publication.
- `make test` uses synthetic signing material, checks restart and duplicate-vote handling, and tests each of the 420 calldata byte positions. A loopback server also checks the signed SSZ body, fork header, empty success response, rejected submissions and redirects. It never needs a live key.

## Public probe check on December 30, 2026

An earlier process stopped on a rejected same-slot check before signing. The old diagnostic combined several checks, so it cannot identify the conflicting field. The corrected unsigned probe verified canonical children at slots 8,938, 8,940 and 8,942 in 4.066, 5.421 and 3.877 seconds from slot start. These measurements exclude signing and submission. The saved response sequences test retries deterministically. The public probes do not establish whether a retry occurred.

## Offline historical vote checks

```sh
build/orb-validator probe-history CONFIG SLOT POST_ROOT POST.ssz CHILD_ROOT CHILD.ssz [PARENT_ENVELOPE.ssz] [--expect-data-root ROOT]
python3 -B tests/orb_probe_history.py build/orb-validator build/beacon --config CONFIG --fixture PUBLIC_8416
python3 -B tests/orb_probe_empty.py build/orb-validator build/beacon --cache ORB_CACHE --jobs 3
```

Supply independently trusted roots for the parent post-block state and its signed direct child. The vote slot must be at or after the parent and before the child, with at most one epoch between blocks. The child's bid identifies the execution branch retrospectively. Supply the signed parent envelope exactly when the child selects its payload. The probe checks the envelope and execution block hash, replays the signed consensus transition and requires a matching signed attestation in the child. It returns JSON with the unsigned data, its SSZ root, the duty dependency and the matching committee positions and validator indices.

Use `--expect-data-root` to compare a specific claim with the SSZ hash tree root of the reconstructed `AttestationData`. A mismatch in any field, including the beacon head or payload index, fails with no JSON output. The comparison also rejects a genuine signed vote for a competing view.

The [Gloas attestation rule](https://ethereum.github.io/consensus-specs/specs/gloas/validator/#attestation) applies to Izar. A same-slot head gets index zero. An older head gets one only on the Full branch. The public regression checks 276 matching seats across slots 8415–8417. At the missed epoch boundary 8416 the source advances to epoch 262 and the target for epoch 263 repeats block 8415. At 8417 just seven seats supported the checked same-slot head in block 8418. The probe selects by authenticated ancestry, regardless of vote counts.

The [Orb prefix regression](../tests/orb_probe_empty.py) replays from genesis and checks 934 signed committee positions across slots 130–134. Missed slots 131 and 132 both retain Full head 130 with index one. Block 134 extends beacon block 133 while building on the execution payload of 130, selecting the Empty branch of 133. Its signed votes for slot 133 include eight for head 133 with index zero and 225 for head 130 with index one. This capture has no missed slot with an Empty parent.

These checks reconstruct one historical branch. They cannot establish which blocks or payloads an individual node had at the attestation deadline. The offline command makes no network requests, performs no Engine or data availability checks and has no signing or publication path.
