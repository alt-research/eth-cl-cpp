# Native libp2p requests

The [GossipSub v1.1 codec](../include/cl/gossipsub.hpp) handles subscriptions, anonymous publications and IHAVE, IWANT, GRAFT and PRUNE control records, including fragmented streams. It checks fork-specific topics and raw Snappy limits. The codec accepts up to 500 control records and 5,000 opaque 20-byte message IDs in total per RPC. It preserves optional PRUNE backoff in seconds. PRUNE peer exchange and unknown fields fail the entire RPC. Run `make test-gossipsub` for the [wire tests](../tests/gossipsub.cpp). The [block subscription](#receive-blocks-over-gossipsub) passes each compressed publication to the consensus gossip validator for SSZ and signature checks.

The C++ requester opens one outbound TCP connection per selected Ethereum peer. It authenticates the peer against its signed Ethereum node record (ENR), exchanges Status, then opens a fresh stream for each request. This supports a bounded [range sync](RANGE-CLI.md), [light client sync](LIGHT-REQ.md) or [historical backfill](BACKFILL.md). The requester uses OpenSSL 3. Only the interoperability tests need Go.

## Pull a trusted range

Supply a network configuration, the authenticated starting state, the expected block and post-state roots at the target slot and a trusted clock. For a Fulu or later range with data availability checks, run

```sh
make -j4 build/range-sync build/beacon-peers
build/range-sync --config "$CONFIG" --peer-enr "$ENR" \
  --current-slot "$CURRENT_SLOT" --state-root "$START_STATE_ROOT" \
  --target-slot "$TARGET_SLOT" --target-root "$BLOCK_ROOT" \
  --target-state-root "$POST_STATE_ROOT" --require-columns "$SETUP" \
  --out next.ssz start.ssz
```

Choose a new output path. The peer cannot supply the trust anchors. The requester verifies the starting state before dialing. It checks the signed transitions and both target roots before publishing the checkpoint. `--require-columns` adds KZG verification for 64 selected columns per blob-bearing block. Execution requires a separately configured Engine. See the [range verification rules](RANGE-SYNC.md#verification-and-persistence) for the checks and persistence order.

* To use the [signed directory](PEER-DIRECTORY.md), replace `--peer-enr "$ENR"` with `--peer-cache "$DIR"`. Use the directory written by `beacon-peers --cache "$DIR"`. The range requester takes a read-only snapshot and rechecks the signatures, quarantine, consensus role and fork. It [selects up to eight eligible TCP peers by default](RANGE-CLI.md#select-peers-from-a-signed-directory). [Deferred custody retries](RANGE-CLI.md#retry-a-fulu-range-on-another-peer) support up to 64 automatic candidates. Add `--peer-id "$ID"` to restrict dialing to a specific identity.
* Repeat either `--peer-id` or `--peer-enr` to select up to eight distinct candidates in the order given. Use one source type per run. An invalid pinned record or endpoint fails input validation. A failed connection or Status exchange can advance to the next candidate. With `--peer-finality` or `--finality-source`, an explicit reset before the first block response starts or a clean empty first range spanning the proven target can also move block retrieval to a new Status peer. The verified proof stays fixed. For Fulu block and column ranges, [`--retry-ranges`](RANGE-CLI.md#retry-a-fulu-range-on-another-peer) preflights additional candidates and lets them take over later failed exchanges.
* The clock defaults to the target slot. Supply `--current-slot N` to set a fixed ceiling for the peer's head. For a moving head, replace that option with `--wall-clock`. This option works with a native peer or `--stream-socket` in requester mode. It requires an accurate local system clock.
* To derive the target from a signed sync committee update, use [`--peer-finality`, `--split-finality` or `--finality-source URL`](RANGE-CLI.md#select-a-target-using-signed-finality) with an independent clock in place of the three target arguments. In split mode reserve the first identity for the proof by default, or specify a larger proof pool with `--proof-peers N`. Select the block connection from the remaining identities. Both peers must pass Status.
* Add `--by-head` for descending ancestry requests. The peer must support that method. The default uses forward ranges.
* The command prints the selected `libp2p_peer`, total `status_requests` and zero-based `selected_peer`. A separate proof provider appears as `libp2p_finality_peer`. Error messages identify the connection stage, protocol and number of accepted response chunks. A reset fails the stream even after a complete chunk.

### Choosing a negotiation clock

When `--retry-ranges` is enabled, add `--defer-reserves` to keep unused
peers disconnected until needed. Each candidate is dialed at most once.
See [range recovery](RANGE-CLI.md#retry-a-fulu-range-on-another-peer) for
the custody requirements and failure diagnostics.

One public mainnet candidate negotiated Status but explicitly declined
the light finality method at a checkpoint of 15,985,792. That attempt
published nothing. A regression now runs Go peers on Yamux and Mplex
with the first peer omitting this method. In `--peer-finality` mode,
the next peer must pass Status and supply the signed update before
replay. In `--split-finality` mode, the first peer's refusal remains
fatal unless the operator reserves additional proof candidates.

With `--wall-clock`, `range-sync` computes the slot from the checkpoint's genesis time, the configured slot duration in milliseconds and the local Unix time. It checks the clock again on receipt of Status. A peer can advance while the connection opens. The requester rejects a clock earlier than the target, a clock that goes backwards during negotiation, a change in fork or fork digest, or a peer head beyond the observed slot.

The clock determines the negotiation fork and request limits. Each historical response still needs its own fork context. The peer must advertise compatible finality and either the requested tip or a later head. In Status v2 the block provider's earliest available slot must also be at or before the target. A proof-only peer may have pruned the blocks. A later head never replaces either trusted target root.

## Mainnet proof and column failover

In [this GCP run](results/mainnet-15985952-split.json), discovery
completed nine lookups across three rounds, excluded 203 previously
seen identities and quarantined three of the 139 identities returned.
An earlier set of candidates ended with a peer error after the proof
request. That run produced no checkpoint.

Starting at slot 15,985,920, the next run used `--split-finality
--proof-peers 3` with two data candidates. The first proof candidate
timed out. The second supplied a finality update with 508 participants
at signature slot 15,986,023. The client skipped the third candidate.
The first data peer supplied 32 blocks and then sent Goodbye during
the column request starting at 15,985,946. The client checked Status
with the remaining data peer and retried the four-slot window.

The replay verified 1,856 columns and 16,320 cell proofs across 29
blob-bearing blocks. The slot 15,985,952 state matched the signed HTTP
follower and Sigma Prime byte for byte. The proof, blocks and columns
all came from native libp2p. Execution was unchecked. The final
`libp2p_peer` identifies the replacement. The report also records the
original block provider. The failed column request closed before its
first response chunk. Partial response recovery has only been exercised
in controlled tests.

Three attempts to resume that checkpoint with fresh peers produced no
new checkpoint. On the first attempt, one candidate declined Status
and the data peer sent Goodbye on the column window starting at
15,985,977. The second attempt exhausted its proof candidates during
connection setup. The third obtained a proof but lost the last data
peer during column retrieval.

### Restarting with pinned targets

Two subsequent processes resumed the same chain using target roots
from the HTTP follower's verified finality updates. They requested
blocks and 64 columns per blob-bearing block from native peers. Both
output states matched the follower and Sigma Prime byte for byte.

| End slot | Missed slot | Signed blocks | Columns | Cell proofs | Sync committee participants |
| ---: | ---: | ---: | ---: | ---: | ---: |
| [15,985,984](results/mainnet-15985984-resume.json) | 15,985,975 | 31 | 1,664 | 13,824 | 499 |
| [15,986,016](results/mainnet-15986016-resume.json) | 15,985,995 | 31 | 1,792 | 15,104 | 506 |

The discovery log recorded nine attempts in three rounds. Eight
succeeded. Repeating the seed list failed before another lookup and
left the log unchanged. In the first range, peer 0 closed during
Status. Peer 1 supplied the blocks and reset its first column stream
before any chunks arrived. Peer 2 supplied all 1,664 columns. The
`range_provider` counts agreed with the archived files. A fresh
peer served the entire second range without a retry. Both processes
used externally selected targets and left execution unchecked.
Continuous native sync remains open.

### Native finality after restart

The [next process](results/mainnet-15986048-native.json) started at
15,986,016 and obtained a finality proof over libp2p for 15,986,048.
The proof had 508 participants at signature slot 15,986,130. The HTTP
follower independently verified the same root with 501 participants
at signature slot 15,986,113. Both states matched Sigma Prime.

Two of the eight TCP candidates had also participated in this round
of UDP discovery. The first proof peer supplied the finality update.
After two failed Status negotiations, peer 5 delivered 32 blocks and
1,664 columns. It sent Goodbye before the first chunk of the window
starting at 15,986,046. Peer 6 declined Status. Peer 7 supplied the
remaining 128 columns. Across 28 blob-bearing blocks the client
verified 14,208 cell proofs. No data came from HTTP during this native
request. The client still needs live head tracking and execution sync.

### Automatic selection on mainnet

The [restart from 15,986,048](results/mainnet-15986080-automatic.json)
used a signed discovery cache without a list of peer IDs. The
[TCP attempt log](RANGE-CLI.md#exclude-previously-selected-tcp-peers)
started with 650 exclusions from earlier network activity and the
latest discovery round. The client reserved eight more identities.
Two proof candidates failed during Noise negotiation. The third
returned a signed finality update for slot 15,986,080 with 508
participants at signature slot 15,986,172.

The first data peer supplied 32 blocks and 1,216 columns. It sent
Goodbye before the first response chunk for the window starting at
15,986,073. A second data peer supplied the last 512 columns. The
client verified 15,232 cell proofs across 27 blob-bearing blocks.
The state matched the HTTP follower and Sigma Prime byte for byte.
The HTTP follower verified the same root at signature slot 15,986,145.
Execution was unchecked.

The [next checkpoint](results/mainnet-15986112-rotation.json) tested
restart after all three proof candidates failed. The first process
reserved eight identities and wrote no checkpoint. A second process
reused the same signed cache and attempt log. It selected eight other
identities and verified finality at 15,986,112 with 508 participants
at signature slot 15,986,192. One peer supplied 31 blocks and 192
columns before sending Goodbye. Another supplied 1,664 columns. Slot
15,986,092 was missed. The client verified 15,488 cell proofs and
matched both independent states. These were separate process launches.
Continuous head tracking and execution sync remain open.

### Nonconsecutive custody columns

The [next native replay](results/mainnet-15986144-custody.json)
verified a finality update for 15,986,144 with 508 participants.
The first data candidate failed during Noise negotiation. Its
replacement advertised 79 custody groups. The requester selected
64 indices from that assignment, spanning columns 0 through 100.
It verified 1,536 columns and 14,976 cell proofs over 24 blob-bearing
blocks. The range contained 31 blocks and missed slot 15,986,132.
The resulting state matched both the HTTP follower and Sigma Prime.
Execution was unchecked.

The [offline test](../tests/compare_mainnet.py) derives the indices
from the discovery node ID and checks the seven linked reports from
15,985,920. This run succeeded in its first batch. The
[loopback test](../tests/range_finality.py) covers automatic second-batch
recovery and exhaustion without checkpoint publication. On Yamux and
Mplex it also resets the first proof stream after Status. A reset before
the response selects a second proof service and keeps the third peer
for data. When the first service sends the success byte before resetting,
the requester contacts neither alternate and writes no checkpoint.

### Mainnet restart at slot 15,999,488

Starting from a signed HTTP checkpoint at 15,999,456, a GCP requester
obtained its next finality proof, all 32 blocks and 1,792 columns over
native libp2p. Three earlier selections failed with a finality RPC error,
insufficient custody after Status and exhausted proof candidates. None
published a checkpoint.

The fourth selection used four dedicated proof candidates. The first
declined the protocol and the second supplied a proof with 511 participants
at signature slot 15,999,567. The data provider supplied every block
and 1,088 columns before sending Goodbye. A reserve supplied the remaining
704 columns. The output matched the signed HTTP follower and Sigma Prime
byte for byte (SHA-256
`74109ab91e1f4fb18c54156771a835732b9de3fc065f12081247ac6824510ab4`).
Execution was unchecked. The [offline comparison](PERFORMANCE-COVERAGE.md#signed-block-replay)
uses the same signed blocks.

A second process resumed from that file using a disjoint peer selection.
It verified a proof with 511 participants at signature slot 15,999,587,
then downloaded 32 blocks and 1,856 columns without a fallback. Its
state at 15,999,520 matched the signed HTTP follower byte for byte
(SHA-256 `31be3dd7315a861cc1b2de353275e01cf5e7f10b45db740f481e0721d961f282`).
These were two separate finalized range requests. Both ran with the
execution client disabled.

### Mainnet custody retry at slot 15,999,776

On January 1, 2027 the requester started from a signed checkpoint at
15,999,744. Its bytes matched the public Sigma Prime state. Two attempts
failed during negotiation or column retrieval. A third selected twelve
new identities including five dedicated proof candidates. A native
proof with 511 participants at signature slot 15,999,853 finalized
15,999,776. The first data peer supplied 32 blocks and 192 columns
before sending Goodbye. A single reserve supplied 1,536 more columns.
The resulting checkpoint matched the signed HTTP follower and Sigma
Prime byte for byte (SHA-256
`f8d96a4ce76e4ea7df72433ea9b99f62d9eea5ff94a82b7c5bdc705b7f2844f9`).
Neither HTTP service supplied proof or block data to the requester.

The same process attempted a second round from the committed state.
Four data candidates sent Goodbye and another sent GOAWAY. The remaining
Status peers did not cover 64 columns. The command exited with a failure
and preserved the first checkpoint and its single archived range.
Execution was unchecked. The [loopback regression](../tests/range_fulu_columns.py)
separately covers recovery with two partial reserves after the eighth
candidate and rollback when their combined coverage is insufficient.

### Two consecutive mainnet checkpoints through 15,999,936

On January 1, 2027 a GCP requester started from a signed HTTP checkpoint
at 15,999,872. It selected nine fresh peer identities, reserving five for
proofs. It obtained both finality proofs, blocks and columns over native
libp2p. Each proof carried 511 participants. Each round checked 31 signed
blocks and 1,792 columns.

| Finalized slot | Signature slot | Columns by supplier | SSZ SHA-256 |
| ---: | ---: | ---: | --- |
| 15,999,904 | 15,999,979 | 704 + 1,088 | `72ecb7690a00ae3f7400b5f0d7fcf5a5bef6e8938d89a7f1c1b1f3874b998efe` |
| 15,999,936 | 16,000,003 | 1,792 | `4a38acd8ba6038759bb93de3edacf21917c2541745a2724881c2147dee5ac671` |

A reserve completed the first range after one rejected column response.
The second round used one data peer and ended with 644,639 cached signer
keys. Both outputs matched the separate signed HTTP follower and public
Sigma Prime states byte for byte. Execution remained unchecked. This
bounded run stopped at finality and did not follow the unfinalized head.

### Restart from 15,999,936 to 16,000,064

The next GCP session used the previous native output directly. The first
attempt exhausted usable column providers after a Goodbye and a failed
Noise negotiation. It produced no checkpoint. After further discovery,
the new range binary (`76bae3bbd695`) selected 14 fresh identities,
including five proof candidates. Its proof at signature slot 16,000,140
carried 510 participants. The selected data peer supplied 127 blocks
and 6,912 columns in two block requests and 32 column requests. Slot
16,000,042 was missed. Execution remained unchecked.

The finalized block root at 16,000,064 was
`0x3c63d49cb20c42ebc4d5df92fa27923867242f81a2c6a7fdfa5abac8f51d00f9`.
The separate HTTP follower verified 511 participants at signature slot
16,000,129. Its SSZ state and the public Sigma Prime state matched the
native output byte for byte (SHA-256
`2a9ec58c37fe26d72fe4ba129bcc3a719e0316d5133c24e0c0fa8a9536e3f813`).
The [block manifest](results/mainnet-16000064.sha256) lists the 189
signed SSZ inputs across all three ranges in replay order.

### Restart from 16,000,064 to 16,000,192

The next native run resumed from the previous SSZ output. The first
attempt stalled on columns at 16,000,089 and published no state. After
further discovery, a signed update with 507 participants at signature
slot 16,000,280 finalized 16,000,192. The requester verified
[128 signed blocks](results/mainnet-16000192.sha256) and 7,424 columns
using four block requests and 35 column requests. It recovered from a
Goodbye, an incomplete response and a Yamux reset. Three peers supplied
32, 0 and 96 blocks and 256, 768 and 6,400 columns respectively.

The finalized block root was
`0xbe283ee1c3cc2b8c079f9924cfb724c69a9829f7ee12891a26cb76a8e902984d`
and the state root was
`0xf187627050d8592dc795bd321ff6c8b9dcedaf63be7270a9233bf088b4e7e08c`.
The HTTP follower and public Sigma Prime state independently matched
the native SSZ output byte for byte, SHA-256
`4b9f18884ffb0488d7bfd09b2b0f248aae19d6c1c10eadc649b5119e5f9be593`.
This checks finalized consensus and availability. It excludes mainnet
execution and continuous unfinalized head tracking.

### Restart from 16,000,192 to 16,000,512

On January 1, 2027 the C++ client restarted from the preceding native
checkpoint. One attempt exhausted its proof providers before replay.
After further discovery, a [public peer run](results/mainnet-16000512-native.txt)
verified a 511-participant update at signature slot 16,000,607. The
proof finalized 16,000,512. Four data providers served [317 signed
blocks](results/mainnet-16000512.sha256) and 17,216 columns. Slots
16,000,267, 16,000,416 and 16,000,484 were missed. Three peers closed
column streams with Goodbye. Deferred replacements completed the range
in 11 block requests and 82 column requests. These were full replacements.
The [split custody test](../tests/range_fulu_columns.py) separately
exercises keeping a healthy session while replacing a partial provider.

The state root was
`0xef2bf3e21522c78364bccf3f4e6e912e4682feb90e67b6a09cdf73e20e7c6e5e`.
The independent HTTP follower reported the same finalized block root
under a different signature at 16,000,577. The native SSZ matched
[Sigma Prime](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/16000512)
byte for byte, SHA-256
`01bdd6e7197d0549daaa989ac3c9fd107c4dae44d88f4dde364b9cca1e95d607`.

### Signed mainnet candidate at 16,000,625

The next restart used that finalized SSZ with `--split-finality`,
`--attested-head`, a wall clock and 64 custody columns. The first
attempt failed on a Goodbye at 16,000,518 and published no checkpoint.
After rotating candidates, [a proof peer](results/mainnet-16000625-native.txt)
supplied an update with 511 participants at signature slot 16,000,626.
It finalized 16,000,544 and attested to 16,000,625. A separate data
peer served [111 signed blocks](results/mainnet-16000625.sha256) and
5,824 columns in four block requests and 20 column requests. Two slots
were missed. The run took 55 seconds including negotiation and replay.

Only after the run did we compare the result to PublicNode. Its
[header at 16,000,625](https://ethereum-beacon-api.publicnode.com/eth/v1/beacon/headers/16000625)
was canonical and unfinalized, with head at 16,000,633. Both roots
matched, as did the finalized checkpoint at 16,000,544. The candidate
SSZ had SHA-256
`b0072ed41a69535dc720c5e15891f95ae3beb4f94155d7b3b402dc019237a77c`.
PublicNode returned HTTP 501 for the full state, so the external
comparison covers header roots only. Both native runs checked consensus
and data availability without an Engine. The candidate is separate from
the finalized restart point. This was a bounded replay without continuous
fork choice.

### Restarting from a signed finalized state

PublicNode subsequently marked 16,000,625 finalized with the same roots.
On January 1, 2027, two more public mainnet sessions used
[`--finalized-out`](RANGE-CLI.md#replay-a-signed-candidate-head) with
split proof and data peers, 64 custody indices and a wall clock. Each
update had 511 participants. Independent HTTP comparisons followed the
native runs.

| Start | Proven restart | Signed candidate | Blocks | Columns | Column retries | Public head when checked |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16,000,512 | 16,000,640 | [16,000,730](results/mainnet-16000730-native.txt) | [216](results/mainnet-16000730.sha256) | 11,264 | 3 | [16,000,757](results/mainnet-16000730-headers.json) |
| 16,000,640 | 16,000,672 | [16,000,759](results/mainnet-16000759-native.txt) | [119](results/mainnet-16000759.sha256) | 6,272 | 2 | [16,000,765](results/mainnet-16000759-headers.json) |

The first attempt to restart at 16,000,640 failed after a peer sent
Goodbye 129 on a column request. It published neither output. Fresh
peers completed the second row in 55 seconds. Both runs checked the
same bytes for all 90 overlapping blocks, covering 245 distinct blocks.
The second used the [streaming checkpoint reader](PERFORMANCE-COVERAGE.md#range-requester-memory).

PublicNode confirmed all four block and state roots. Both candidates
were unfinalized at comparison time. The finalized files matched
Sigma Prime's checkpoint service byte for byte. Their SHA-256 digests
in order were `f10f86c95aefa80e4eec2f84eca11ff5810d6d5c67b611d361d749030293980a`
and `c446d77992a12ca95b04922349f65badf5168f997e4ae3e85013a0ff2247c790`.
Neither run used a mainnet Engine or maintained live fork choice.

Both candidates later finalized with the same roots. From 16,000,672
one attempt ended with Goodbye 129 on a column request. Fresh peers
then supplied [212 signed blocks](results/mainnet-16000884.sha256)
and [11,264 columns](results/mainnet-16000884-native.txt) through
16,000,884. The [public comparison](results/mainnet-16000884-headers.json)
found the candidate canonical at head 16,000,896. The restart file at
16,000,800 matched Sigma Prime byte for byte. The next round ran out
of eligible proof peers. It left both first-round files intact.

Five subsequent selections from 16,000,800 failed during Status,
column retrieval, block retrieval, proof negotiation or custody selection.
None published a state. Two consecutive candidate rounds succeeded
with [mainnet archives](PERFORMANCE-COVERAGE.md#two-signed-candidate-rounds)
and [Hegotá archives with eth-cpp](HEGOTA-1.md#two-signed-candidate-rounds)
over native loopback. A [later run](#two-signed-rounds-on-live-mainnet-peers)
also completed both rounds with live mainnet peers.

At head 16,001,029, [PublicNode reported](results/mainnet-16000884-finalized.json)
the earlier candidate at 16,000,884 finalized with unchanged block and
state roots. A subsequent run from 16,000,800 rotated to a fresh pool
after four peers reset before returning a multistream greeting. It
reached column retrieval in the second pool, then stopped after a
Goodbye 129 at 16,000,829. Four subsequent selections failed twice
during RPC negotiation, once for insufficient custody after Status
and once for insufficient advertised custody before dialing. All five
runs left the earlier checkpoint intact and published no partial archive.

### Selecting peers with enough history

[Rattle checks a helper's retained history](https://github.com/alt-research/eth-cl-rattle/blob/v0.5.1/crates/peers/src/pool.rs#L1666-L1676)
before assigning columns. The C++ range requester applies the same
principle to the whole retry interval. Previously, a pruned primary
could move the search cursor past a block that a standby still had.
With `--retry-ranges`, each initial custodian now passes the same
history check as a standby. The [Fulu regression](../tests/range_fulu_columns.py)
checks both eager and deferred negotiation. It also checks that two
pruned peers cannot publish an incomplete replay. With
`--native-libp2p build/libp2p-native --pool-size 64`, 61 closed ports
preceded a primary that supplied an incomplete column window. Two
partial reserves then covered all 64 indices together. Both signed
blocks and all 128 verified columns matched the fixture.

[Lighthouse checks sampling subnet coverage](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/network/src/sync/range_sync/chain.rs#L1166-L1185)
using connected peers with sufficient history. C++ also checks the
signed directory before opening connections. When the highest custody
counts overlap too heavily, it [searches for complementary providers](RANGE-CLI.md#select-column-indices)
within the same dial budget. A signed advertisement alone cannot satisfy
the subsequent Status and column proof checks.

With a two-peer limit, the native regression generates providers with
44, 32 and 31 groups. The first two overlap too much. The 31-group
provider completes the set with the first peer. Only those two IDs
enter the log. When every pair falls short, the log stays empty
and no peer receives a connection.

### Public mainnet restart through 16,001,120

From the finalized state at 16,000,800 the [native requester](results/mainnet-16001120-native.txt)
verified a 508-participant finality update signed at 16,001,189.
The run took 96 seconds and checked [319 signed blocks](results/mainnet-16001120.sha256)
and 17,920 columns. Slot 16,000,952 was missed. All 84 blocks shared
with the earlier signed candidate matched byte for byte. Six peers
contributed data across two block retries and three column retries.

[PublicNode](results/mainnet-16001120-headers.json) confirmed the finalized
block and state roots at head 16,001,196. The output matched
[Sigma Prime's SSZ](https://mainnet.checkpoint.sigp.io/eth/v2/debug/beacon/states/16001120)
byte for byte. Its SHA-256 was
`44f4c49b639d97a27f25c1c9d21ea7bd2989b4b163a278f365b859f2b81d95f5`.
The live run exercised provider replacement. The loopback fixture above
isolates the new selection rule. Mainnet execution stayed unchecked.

After restarting from that file, a [511-participant update](results/mainnet-16001204-native.txt)
confirmed the same finalized checkpoint and signed the candidate at
16,001,204. The requester replayed [83 blocks](results/mainnet-16001204.sha256)
and verified 4,864 columns. It reproduced the starting checkpoint
byte for byte and wrote the candidate separately.
[PublicNode](results/mainnet-16001204-headers.json) confirmed both roots
at head 16,001,212. The candidate was still unfinalized at that point.
The second round ended after a block provider sent Goodbye 129 on
the first request. Both first-round files were unchanged and no
second checkpoint or partial archive was published.

[PublicNode later confirmed](results/mainnet-16001204-finalized.json)
16,001,204 finalized with unchanged roots. With the new
[custody allocation](RANGE-CLI.md#follow-consecutive-finalized-ranges),
the next run started from the same trusted checkpoint at 16,001,120.
The first five proof providers failed Status. A fresh batch supplied a
[511-participant proof](results/mainnet-16001340-native.txt). Two data
providers served [219 blocks](results/mainnet-16001340.sha256) and
12,864 columns. The first 83 blocks matched the earlier run byte for
byte. The finalized state at 16,001,248 matched Sigma Prime and
[PublicNode confirmed both roots](results/mainnet-16001340-headers.json)
of the candidate at 16,001,340 at head 16,001,347. A Yamux reset on a
column request starting at 16,001,294 stopped round two. Both first-round
files remained intact. At head 16,001,408, [PublicNode reported](results/mainnet-16001340-finalized.json)
16,001,340 finalized with unchanged roots. Mainnet execution was unchecked.

### Two signed rounds on live mainnet peers

With the [revised signer cache](PERFORMANCE-COVERAGE.md#reusing-validated-signer-keys),
the first selection from 16,001,248 stopped during proof negotiation.
The next run used seven proof candidates and a pool of 32. A
[511-participant update](results/mainnet-16001378-native.txt) confirmed
16,001,312 and signed 16,001,378. Three providers served
[130 blocks](results/mainnet-16001378.sha256) and 7,488 columns, with
two column retries. All 92 overlapping blocks matched the preceding
archive. The restart file matched Sigma Prime byte for byte.
[PublicNode](results/mainnet-16001378-headers.json) matched the candidate
at head 16,001,385.

The same process resumed from 16,001,312 and selected 32 fresh peer
identities. Another [511-participant update](results/mainnet-16001410-native.txt)
advanced finality to 16,001,344. One provider served
[96 blocks](results/mainnet-16001410.sha256) and 5,440 columns. Slots
16,001,383 and 16,001,387 had no canonical block. All 66
overlapping blocks matched the first round. The second finalized state
matched Sigma Prime byte for byte. At head 16,001,414,
[PublicNode confirmed](results/mainnet-16001410-headers.json) the roots
of the signed candidate at 16,001,410. Both candidates were unfinalized
when sampled. The run stopped after two rounds without a mainnet Engine.

### Restart with a wider mainnet peer pool

Later public checks confirmed that [16,001,378](results/mainnet-16001378-finalized.json)
and [16,001,410](results/mainnet-16001410-finalized.json) finalized with
unchanged roots. The next process used the verified state at 16,001,344
and retained the previous peer exclusions. An initial attempt stopped
on a peer Goodbye while requesting columns at 16,001,357.

With seven proof candidates in a pool of 56, a
[511-participant update](results/mainnet-16001507-native.txt) advanced
finality to 16,001,440. Four providers supplied
[161 signed blocks](results/mainnet-16001507.sha256) and 8,896 columns
with three column retries. [PublicNode](results/mainnet-16001507-headers.json)
matched the candidate at 16,001,507 at head 16,001,514.

The next [signed update](results/mainnet-16001539-native.txt) advanced
finality to 16,001,472. Two providers served
[99 blocks](results/mainnet-16001539.sha256) and 5,248 columns, including
one retry after a Goodbye. All 67 overlapping blocks matched.
[PublicNode](results/mainnet-16001539-headers.json) confirmed the candidate
at 16,001,539 at head 16,001,542. Both finalized states matched Sigma
Prime byte for byte. The signed candidates were unfinalized when sampled.

The third round lost the column stream at 16,001,561 before receiving
any chunks for that window. No replacement covered the request. The
process exited with both earlier checkpoints unchanged and published
no third range. Mainnet execution and live fork choice remain unchecked.

### Keeping a path through smaller custodians

[Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/network/src/sync/network_context.rs#L579-L615)
checks each requested column against the custody of the available peers.
For C++ deferred retries we use signed custody records to choose a set
that smaller standbys could serve together, while preserving full
replacements. The selection stays fixed throughout a run. The
[loopback regression](../tests/range_fulu_columns.py) lost a primary with
128 groups and an offline standby with 127. Two peers with 40 and 39
groups supplied the original selection after the partial window was discarded.

A second regression gives an offline peer 63 groups and three live
reserves 62, 61 and 60. The first 64 indices covered by their union
include a column available only from the offline peer. Counting distinct
backups per index finds 64 with at least two each. The live peers then
serve the same window and indices after the primary disconnects.

Public checks confirmed both [16,001,507](results/mainnet-16001507-finalized.json)
and [16,001,539](results/mainnet-16001539-finalized.json) finalized unchanged.
Our first restart from 16,001,472 exhausted its providers at 16,001,561.
After further discovery the [next signed update](results/mainnet-16001666-native.txt)
had 509 participants and advanced finality to 16,001,600.
One provider served [193 blocks](results/mainnet-16001666.sha256) and
10,688 columns without a retry. The selected indices spanned 0 through
71. Slot 16,001,601 had no canonical block. The finalized snapshot
matched Sigma Prime byte for byte. [PublicNode](results/mainnet-16001666-headers.json)
confirmed the unfinalized candidate at 16,001,666 at head 16,001,673.
This run exercised the new selection on live peers. The two-peer
recovery above was a controlled test.

In the same process a [second signed update](results/mainnet-16001701-native.txt)
with 511 participants advanced finality to 16,001,632. A new peer served
[100 blocks](results/mainnet-16001701.sha256) and 5,568 columns under a
different selection. All 65 overlapping signed blocks matched. The new
restart state matched Sigma Prime and [PublicNode](results/mainnet-16001701-headers.json)
confirmed the unfinalized tip at 16,001,701 at head 16,001,705.

Only 28 fresh identities remained for the third batch. After a failed
Status exchange the next block provider sent Goodbye 129 on a column
request starting at 16,001,641. No replacement covered that selection.
The process exited without publishing a third range. Both previous
restart files retained their original hashes. These are bounded signed
replays with no mainnet Engine or continuous head tracking.

PublicNode later reported both [16,001,666](results/mainnet-16001666-finalized.json)
and [16,001,701](results/mainnet-16001701-finalized.json) finalized with
unchanged block and state roots. After discovery, the requester divided
the remaining identities across three rounds, reserving 50 in the first.
Starting from 16,001,632, a [511-participant proof](results/mainnet-16001803-native.txt)
advanced finality to 16,001,728. Four data providers served
[171 blocks](results/mainnet-16001803.sha256) and 9,600 columns.
The client recovered from two failed column streams and a failed block
stream. All 69 overlapping signed blocks matched the previous run.
Sigma Prime matched the checkpoint bytes and [PublicNode](results/mainnet-16001803-headers.json)
confirmed the unfinalized candidate at 16,001,803 at head 16,001,808.

The [second round](results/mainnet-16001827-native.txt) reserved another
50 identities. A fresh peer served [99 blocks](results/mainnet-16001827.sha256)
and 5,440 columns without a range retry. The client verified a proof
with 511 participants and reproduced the checkpoint at 16,001,760 byte
for byte. All 75 overlapping blocks matched. [PublicNode](results/mainnet-16001827-headers.json)
confirmed the unfinalized candidate at 16,001,827 at head 16,001,831.

The third round reserved 46 fresh identities. Three peers sent Goodbye
on column streams starting at 16,001,778 and 16,001,783 before returning
any chunks. The remaining peers could not complete the window. The
requester stopped with the first two checkpoints intact. Sharing the
reservations left more attempts available in this round, but advertised
custody alone did not ensure that a peer would serve the data.
At public finality 16,001,824, [the first candidate](results/mainnet-16001803-finalized.json)
was finalized with the same block and state roots.

After further discovery, the [single-round restart](results/mainnet-16001893-native.txt)
from 16,001,760 retained all earlier exclusions and verified a proof
with 509 participants. Four peers served [132 signed blocks](results/mainnet-16001893.sha256)
and 7,488 columns despite two column failures and one block failure.
All 67 overlapping blocks matched. The public header service returned
404 for slot 16,001,888. The checkpoint at 16,001,824 matched Sigma
Prime byte for byte. [PublicNode](results/mainnet-16001893-headers.json)
confirmed the unfinalized candidate at 16,001,893 at head 16,001,900.
This was a bounded consensus replay without mainnet execution validation.

### Restarting at a missed epoch boundary

PublicNode later confirmed unchanged finalized roots for
[16,001,827](results/mainnet-16001827-finalized.json) and
[16,001,893](results/mainnet-16001893-finalized.json). Starting at
16,001,824, the [first round](results/mainnet-16001953-native.txt)
verified a 511-participant update. The checkpoint was 16,001,887,
the last block before the missed boundary. Two providers supplied
[128 signed blocks](results/mainnet-16001953.sha256) and 7,424 columns
with one column retry. All 68 blocks shared with the prior run
matched. [PublicNode](results/mainnet-16001953-headers.json) saw the
candidate at 16,001,953 with head 16,001,958.

The [second round](results/mainnet-16001988-native.txt) restarted from
16,001,887, crossed the missed slot again and advanced finality to
16,001,920 with 501 participants. One provider supplied
[100 signed blocks](results/mainnet-16001988.sha256) and 5,312 columns.
All 65 overlapping blocks matched. [PublicNode](results/mainnet-16001988-headers.json)
saw the candidate at 16,001,988 with head 16,001,991. Both candidates
were unfinalized when sampled. Both finalized states matched Sigma
Prime byte for byte. The requester did not validate mainnet execution.
At public finality 16,001,984, the [candidate at 16,001,953](results/mainnet-16001953-finalized.json)
had finalized with both roots unchanged.
At public finality 16,002,016, [16,001,988](results/mainnet-16001988-finalized.json)
also matched both original roots.

The next two attempts from 16,001,920 stopped on a peer Goodbye during
column retrieval and a stream reset during block retrieval. With fresh
peers, 16-slot block requests and three-slot column windows, the
[next round](results/mainnet-16002171-native.txt) verified finality at
16,002,080 with 511 participants. Its finalized SSZ matched Sigma Prime.
Six data providers supplied [250 signed blocks](results/mainnet-16002171.sha256)
and 14,336 columns. The requester replaced five failed column responses.
Slot 16,002,012 was missed and all 68 overlapping signed blocks matched.
[PublicNode](results/mainnet-16002171-headers.json) confirmed the
candidate at 16,002,171 at head 16,002,181. It was still unfinalized.
The following round stopped on a column stream reset at 16,002,150
without replacing that checkpoint. Mainnet execution remains unchecked.
When [public finality reached 16,002,176](results/mainnet-16002171-finalized.json),
the candidate at 16,002,171 had finalized with both roots unchanged.

The first restart at 16,002,080 exhausted replacements after an
incomplete column response at 16,002,273. A [fresh peer batch](results/mainnet-16002322-native.txt)
verified finality at 16,002,240 with 511 participants. The finalized
SSZ matched Sigma Prime byte for byte. Three peers supplied
[240 signed blocks](results/mainnet-16002322.sha256) and 13,120
columns, with two replacements after Goodbye messages. All 91
overlapping signed blocks matched. PublicNode returned 404 for slots
16,002,191 and 16,002,200 and [confirmed both candidate roots](results/mainnet-16002322-headers.json)
at slot 16,002,322, six slots behind the sampled head. This candidate
was still unfinalized. The requester did not check mainnet execution.

The [second round](results/mainnet-16002342-native.txt) restarted at
16,002,240. A different proof peer supplied finality at 16,002,272
with 511 participants. The finalized SSZ matched Sigma Prime. One
data peer supplied [102 signed blocks](results/mainnet-16002342.sha256)
and 5,504 columns. All 82 overlapping blocks matched the first round.
[PublicNode](results/mainnet-16002342-headers.json) confirmed both roots
for the candidate at 16,002,342 at sampled head 16,002,345.
Later the same endpoint reported both candidates finalized, with
unchanged block and state roots at [16,002,322](results/mainnet-16002322-finalized.json)
and [16,002,342](results/mainnet-16002342-finalized.json).
The following restart stopped when a dedicated proof peer returned
`ResourceUnavailable`. The requester now [tries the next dedicated
peer](RANGE-CLI.md#rotate-unavailable-proof-services) after a complete
code 3 frame and clean end of stream.

Two more attempts started from 16,002,272. The first ran out of
replacements following peer disconnects. The second used a three-second
[dial deadline](RANGE-CLI.md#limit-the-time-spent-connecting) and
reached a request starting at 16,002,545 before receiving a disconnected
range. Neither published a checkpoint. With `--retry-ranges`, the
requester now checks the first parent while the entire reply is still
staged. A [signed Fulu test](../tests/range_fulu_columns.py) omits
the first block, recovers both blocks from another provider and checks
that the failed provider receives no credit. It also checks rollback
when both replies omit the first block.

The next public run from the same checkpoint exhausted its replacements
after a Goodbye during column retrieval for slot 16,002,464. It published
no state. The last independently cross-checked native candidate in this
series remains 16,002,342.

A further attempt from 16,002,272 ran out of providers after a Goodbye
at 16,002,401. The separate HTTP follower verified the [finalized header
at 16,002,592](results/mainnet-16002592-anchor.json) with 474 sync
committee participants. Its state matched Sigma Prime byte for byte.
The [C++ history](results/mainnet-16002592-history.json) contains the
same roots at 16,002,272, 16,002,322 and 16,002,342 and commits to
execution block 26,761,429. This checkpoint bridges the gap via HTTP.
No mainnet execution was performed.

The first native run from 16,002,592 exhausted replacements on a
column request starting at 16,002,613. The last provider sent
[Goodbye 129](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/lighthouse_network/src/rpc/methods.rs#L271).
The requester published no state. [Custody-aware discovery](DISCOVERY.md#keep-signed-custodians-available-for-sync)
can reserve more signed identities for the next replay.

After refreshing the directory, a [second native run](results/mainnet-16002791-native.txt)
from that same HTTP checkpoint verified [198 signed blocks](results/mainnet-16002791.sha256)
and 10,432 columns. Slot 16,002,674 was skipped. Six peers supplied data
across two block and four column fallbacks. A separate peer provided
the finality proof with 511 participants. The restart state at 16,002,720
matched Sigma Prime byte for byte. The [public headers](results/mainnet-16002791-headers.json)
matched both that checkpoint and the unfinalized candidate at 16,002,791,
nine slots behind the sampled head. This was a bounded attested replay
without independent head selection or Engine validation.
At [public finality 16,002,816](results/mainnet-16002791-finalized.json)
the candidate's block and state roots were unchanged. Neither public
state endpoint returned the candidate bytes for a direct comparison.

The [next native run](results/mainnet-16002907-native.txt) started at
16,002,720. It checked [187 signed blocks](results/mainnet-16002907.sha256)
and 9,856 columns. The first 71 signed blocks matched the previous run.
The requester replaced one incomplete column response and retried one
block range. A separate proof with 511 participants established finality
at 16,002,816. Its state matched Sigma Prime byte for byte.
[PublicNode](results/mainnet-16002907-headers.json) confirmed the block and
state roots at the candidate slot 16,002,907, six slots behind its head.
Execution was unchecked and the candidate was still unfinalized.
The block and state roots [matched again](results/mainnet-16002907-finalized.json)
after finality advanced to 16,002,912.

With [on-demand reservation](RANGE-CLI.md#exclude-previously-selected-tcp-peers)
and a 64-peer limit, only [eight new identities](results/mainnet-16002907-reservations.json)
entered the log. Five were proof candidates and three supplied data.
In the signed directory, 67 of 71 previously unreserved TCP custodians
remained eligible by advertisement. Whether each would serve the required
columns is unknown.

The [next run](results/mainnet-16003019-native.txt) required the attested
header to be [within eight slots](RANGE-CLI.md#replay-a-signed-candidate-head)
of the trusted clock at proof selection. Starting at 16,002,816, it
checked [202 signed blocks](results/mainnet-16003019.sha256), skipping
slot 16,002,926. The first 91 block files matched the previous replay.
Six data providers supplied 10,496 columns with five column retries.
A 511-participant proof established finality at 16,002,944, where the
restart state matched Sigma Prime byte for byte. The signed candidate
at 16,003,019 matched [PublicNode](results/mainnet-16003019-headers.json)
at sampled head 16,003,027. Its block and state roots [matched again
after finalization](results/mainnet-16003019-finalized.json) at finalized
slot 16,003,040. This was a bounded consensus replay.
It did not select the live head by fork choice or execute payloads.

The first restart from 16,002,944 ended with Goodbye 129 during a column
request. It reserved 21 identities and produced no checkpoint. After
further custody-aware discovery, the [next run](results/mainnet-16003182-native.txt)
used eight fresh identities. One proof peer supplied a 511-participant
update and three data peers supplied [238 signed blocks](results/mainnet-16003182.sha256)
and 11,968 columns. The client retried two column requests. The first
75 signed blocks matched the previous replay. The finalized state at
16,003,104 matched Sigma Prime byte for byte. The attested block and
state roots at 16,003,182 matched [PublicNode](results/mainnet-16003182-headers.json)
at sampled head 16,003,188. The [later finalized observation](results/mainnet-16003182-finalized.json)
confirmed both roots at finalized slot 16,003,200.

The next two-round request committed [one round](results/mainnet-16003284-native.txt).
The first block provider disconnected. A reserve served
[179 signed blocks](results/mainnet-16003284.sha256), skipping 16,003,198,
and 9,024 columns. The first 78 blocks matched the previous range.
The 511-participant update finalized 16,003,200. Its state matched
Sigma Prime byte for byte and the block and state roots of the candidate
at 16,003,284 matched [PublicNode](results/mainnet-16003284-headers.json)
at sampled head 16,003,288. [Both roots matched after finalization](results/mainnet-16003284-finalized.json)
at 16,003,296. The second round failed after a Goodbye 3
during column retrieval. It published no new checkpoint. Neither run
used a mainnet execution engine.

A restart with four-slot column windows failed at 16,003,297 with
Goodbye 129. After discovery, a [new run](results/mainnet-16003383-native.txt)
with eight-slot windows recovered from an incomplete column response
at 16,003,233. Two providers served [182 signed blocks](results/mainnet-16003383.sha256)
and 8,960 verified columns. All 84 overlapping blocks matched, with a
missed slot at 16,003,321. The new peer set and changed window size
prevent attributing the recovery to either change alone.

The 511-participant proof finalized 16,003,296. The restart state
matched Sigma Prime byte for byte. Both candidate roots at 16,003,383
matched [PublicNode](results/mainnet-16003383-headers.json) at sampled
head 16,003,387. This attested candidate was unfinalized at sampling.
Execution remained unchecked.

### Two rounds from public Hegotá 1 archives

On January 1, 2027 the [multi-round requester](RANGE-CLI.md#follow-consecutive-finalized-ranges)
started from slot 21,600. Go libp2p hosts on loopback served two signed
C++ archives ending at 21,728 and 21,888. The first proof finalized 21,632
and the second finalized 21,792. Both carried 512 participants. The
requester replayed 32 then 160 blocks and retained 4,409 signer keys.
Both public block and state roots matched, and the final SSZ matched
the public beacon state byte for byte.

A wall-clock replay also exhausted a batch of unavailable hosts in
round two. It reloaded the committed 21,632 checkpoint and finished
with the same state using the next two peers. Both runs used local
transport and archived public chain data without KZG or Engine checks.
They did not measure public peer availability or live head sync.

## Connection behavior

The [TCP implementation](../src/libp2p.cpp) follows the [consensus networking specification](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#encryption-and-identification).

1. Read a numeric IPv4 or IPv6 address and TCP port above 1024 from the ENR. Prefer IPv4 if both are present. The [address policy](../src/p2p_address.hpp) excludes local and special-use destinations by default. `--allow-loopback` restricts every address to `127.0.0.1` or `::1` for controlled tests.
2. Select `/noise` via multistream-select 1.0. The [Noise XX initiator](../src/libp2p_noise.cpp) checks the peer's secp256k1 identity and its signature binding the Noise static key to that identity. The requester generates a fresh in-memory identity per connection. It does not use validator keys.
3. Offer [Yamux](../src/libp2p_yamux.cpp) first and [Mplex](../src/libp2p_mplex.cpp) second. Negotiate the Ethereum protocol on each stream, write the request and close the write half. The deadline covers setup, negotiation and reply processing for that request. The receiver bounds framing and reads through clean EOF.
4. Start with Status v1 before Fulu or v2 from Fulu. A light-only client supplies its network's genesis block root and advertises slot zero before bootstrap. Backfill derives its head and finality from the trusted registry. The archive responder and Unix socket modes remain available separately.

For block ranges and ancestry, payload ranges and column requests, the
outbound Yamux stream advertises a 4 MiB receive window. The SYN grants
the extra credit over the initial 256 KiB. The client replenishes it only
after delivering at least half a window to the reader. A new control
stream starts at 256 KiB. The stream's send credit, peer-initiated
streams and SSZ limits remain independent.

### Peer-initiated control streams

While processing an outbound request, both multiplexers can serve [control streams](../src/libp2p_control.cpp) that the peer opens on the same authenticated connection. This also works while the first outbound Status is waiting for its reply.

| Peer request | Local reply |
| --- | --- |
| Identify `/ipfs/id/1.0.0` | The connection's Noise-authenticated public identity, agent `eth-cl-cpp/1` and supported control protocols. The requester advertises no listening addresses. |
| libp2p Ping `/ipfs/ping/1.0.0` | Echo each complete 32-byte challenge. |
| GossipSub `/meshsub/1.1.0` | The range requester accepts one incoming subscription stream. It tracks remote topics without subscribing or publishing. |
| Ethereum Status | Check the peer's fork digest, head and finality, then return the local Status used to open this session. An incoming Status cannot satisfy the outbound handshake or select a branch. |
| Ethereum Ping | Return the local metadata sequence number, currently zero. |
| Ethereum Goodbye | Reply with one zero uint64 chunk, close the session and report the peer's numeric reason. |
| Ethereum Metadata | Serve v1, adding v2 from Altair, v3 from Fulu and v4 from Izar. Downloading columns creates no custody claim. |

Ethereum requests require a write half-close. Unsupported offers receive `na` during negotiation. Malformed control requests reset that stream. Each multiplexer tracks up to 64 peer-initiated stream IDs per connection, with at most eight active handlers. Each control handler can receive and send up to 64 KiB per direction. The outbound request deadline still applies. Exceeding session limits or violating mux framing can terminate the connection.

A malformed Goodbye resets its stream. A valid Goodbye ends the session on both multiplexers, even if the other side closes before receiving the reply. Yamux GOAWAY also reports its reason code. With `--peer-finality` or `--finality-source`, these explicit disconnects allow the same first-range handoff as a reset. The requester never redials the departing peer. Once a single response byte arrives, any disconnect is fatal. The requester has no listening socket, peer-facing block or column server, QUIC transport, persistent identity or automatic peer maintenance.

[Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/lighthouse_network/src/rpc/methods.rs#L257-L277)
and [Prysm](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/p2p/types/rpc_goodbye_codes.go#L11-L36)
use reason 129 for too many connected peers and 3 for a generic fault.
These codes alone cannot identify a faulty request or the remote client.

During range sync the requester accepts only subscription changes on the
GossipSub stream, with at most 64 KiB, 64 frames and 500 active topics.
On success, `libp2p_remote_topics N frames M` reports changes received
from the selected block peer when at least one valid frame arrived.
This does not establish propagation or custody. In the Go loopback test,
both Yamux and Mplex received fragmented announcements of three topics
and a subsequent unsubscribe, leaving two topics across two frames.

## Receive blocks over GossipSub

In a [`beacon-forks` event log](BRANCH-REPLAY.md#receiving-blocks-from-a-peer), replace up to 32 block file events in distinct slots with `SLOT OFFSET_MS mesh_block`. The event takes no filename. Select one peer with `--peer-enr "$ENR"` or `--peer-cache "$DIR" --peer-id "$ID"`. Batch mode disables peer access.

The requester authenticates the peer and exchanges Status using its checked local head. The two peers open separate `/meshsub/1.1.0` streams on the same connection. The requester subscribes to `beacon_block` for the scheduled fork digest and sends GRAFT once the peer has advertised a matching subscription. Every scheduled receive reuses those streams. A matching PRUNE, an unsubscribe or a publication before GRAFT ends the run. The receiver accepts one anonymous publication per publishing RPC and checks each signed block through [consensus gossip and fork choice](../src/branch_main.cpp) before advancing. The peer's Status cannot choose the target.

After negotiation, a peer can close its unused write half of the requester's
outbound mesh stream. The requester can still send its subscription and
GRAFT there and receive publications on the peer's separate stream.
[Yamux](../tests/libp2p_yamux.cpp) accepts FIN with the final negotiation
bytes, on an empty DATA frame or on a window update.
[Mplex](../tests/libp2p_mplex.cpp) accepts a receiver close. Both reject a
second close, unsolicited data on that stream and a reset even after the
half-close. Early EOF on the publication stream still fails the subscription.

* The connection admits one inbound mesh stream with a shared 16 MiB receive budget and a limit of 64 GossipSub RPCs. `--peer-timeout-ms` covers connection setup, Status, negotiation and all scheduled receives, including intervening processing. The default is 15,000 ms and the accepted range is 1 to 300,000 ms.
* On public addresses, the local wall clock must place the requested slot at the current or next slot with the same fork digest. Receipt must occur in the requested slot at or after the event offset. The following observation must allow for the actual receipt time. `--allow-loopback` confines the connection to loopback and uses the event log clock for fixture replay.
* If negotiation crosses a slot boundary, both directions of Status check the peer's head at receipt. A backward clock, a future head or a change of fork or digest fails the check.
* The report counts imported blocks in `mesh_blocks`. Normally the final observation must match both supplied target roots. To inspect a candidate without those roots, use `--observe-mesh --consensus-only` and end the log with `mesh_block` followed by `observe_head`. Every observation then has `verified=false`.

The subscription ends after the final scheduled publication. It does not relay publications, score peers, reconnect after failure, rotate topics or follow the public head continuously.

### Receive aggregates over GossipSub

Use `SLOT OFFSET_MS mesh_aggregate` for a subscription to
`beacon_aggregate_and_proof` on forks that allow it. Supply both target
roots. Schedule at most one receive per topic per slot, with a total
limit of 32 events. A referenced block can come from a local event or a
preceding `mesh_block` on the same connection. The receiver subscribes
to both topics once and checks GRAFT separately for each. Even when a
read contains multiple complete RPCs, publication order must match the
schedule. A PRUNE or unsubscribe on either topic stops the session.
The offset gives the earliest acceptable receipt in that slot. A valid vote for that same
slot enters the pending queue until the next slot. The cumulative
`mesh_aggregates` count measures acceptance, even while a vote is pending.
Izar disables this topic.

The [Fulu regression](../tests/branch_aggregate_gossip.py) compares all
three observations against file replay. With both Yamux and Mplex, a
direct peer and the Go router delivered the same signed aggregate at
slot 2. A second scenario supplied both the sibling block and its vote
on one connection. The sibling became head at slot 3. Corrupt signatures
and aggregates sent on the block topic failed without emitting observations.

```sh
python3 -B tests/branch_aggregate_gossip.py build/beacon-forks \
  --vectors "$VECTORS" --native-libp2p build/libp2p-native
```

### Receive execution payload envelopes

On Gloas or later, schedule `SLOT OFFSET_MS mesh_envelope` to subscribe
to `execution_payload`. Import the block first from disk or the same peer.
Supply both target roots. The following example receives the proposal
and envelope in slot 1 and observes the resulting branch.

```text
1 0 mesh_block
1 1 mesh_envelope
1 2000 observe_head
```

The receiver counts accepted envelopes in `mesh_envelopes`. It allows up
to three distinct topics where the fork permits them. Each queued public
publication retains the time its RPC completed, including when several
RPCs arrive together. An early or out-of-slot receipt fails even if the
client processes the message later. Loopback uses simulated event times.

With the Go peer built as below, run the [historical Orb 1 test](../tests/mesh_envelope.py)
with `python3 -B tests/mesh_envelope.py build "$orb1_capture"`. It compares
direct and routed messages against file replay and rejects a corrupt or
misrouted second envelope without publishing either observation. The
[Orb 2 test](ORBIT.md#orb-2-gossipsub-and-execution) also checks execution.

### Loopback checks with signed blocks

Build the native client and the [Go test peer](../tests/libp2p_native.go) using Prysm's pinned module graph. Set `DEVNET` to the signed 39-block Fulu/Gloas capture.

```sh
make -j4 build/beacon build/range-sync build/beacon-forks test-libp2p test-gossipsub
make build/libp2p-native PRYSM=../eth-cl-refs/prysm
python3 -B tests/libp2p_mesh.py build "$DEVNET"
```

The [devnet test](../tests/libp2p_mesh.py) compares each of 15 signed Fulu heads against local replay across an epoch boundary. It requires one Status and one mesh negotiation for the sequence. On both Yamux and Mplex, the Go peer runs the `go-libp2p-pubsub` v0.20.0 router with StrictNoSign. Its event tracer checks the subscriber identity and GRAFT before publication. A direct handler splits frames across writes and checks the subscription and GRAFT bytes. A separate run interleaves a local parent with two peer proposals. On each multiplexer the handler tests a corrupted proposer signature, wrong fork digest, forbidden `from` field, PRUNE and a publication in the subscription RPC. The signature, digest and PRUNE faults also run after a valid first proposal. Each rejection must leave stdout empty.

For the [mainnet capture test](../tests/libp2p_mesh_mainnet.py), set `CONFIG` and `SETUP` to the pinned mainnet configuration and KZG setup. Use the post-state at 15,982,656 for `STATE` and the [archive ranges](results/mainnet-15982688-libp2p.json) ending at 15,982,656 and 15,982,688 for `FIRST` and `SECOND`. Each directory must contain its signed blocks and column lists. The driver checks the fixture digests before starting the peers.

```sh
python3 -B tests/libp2p_mesh_mainnet.py build "$CONFIG" "$SETUP" "$STATE" "$FIRST" "$SECOND"
python3 -B tests/libp2p_mesh_mainnet.py build "$CONFIG" "$SETUP" "$STATE" "$FIRST" "$SECOND" --router
```

Add `--pair` to both commands to continue through slot 15,982,658. The server's Status advertises 15,982,657 at the first simulated receipt. The test requires the same connection for both proposals, all three block and state roots including the anchor, and cumulative verified column counts of 64, 128 and 192. Only the last row can have `verified=true`.

The [recorded runs](results/mainnet-15982657-mesh.jsonl) delivered the signed proposal at 15,982,657 over loopback. The direct handler and Go router each ran on Yamux and Mplex. C++ matched the expected block and post-state roots and verified 64 columns each for the anchor and its child from local files. These runs used `--consensus-only`. Public mesh delivery, peer-supplied columns and execution validation remain untested by this replay.

The [two-proposal runs](results/mainnet-15982658-mesh.jsonl) passed the
same four transport and publisher combinations. Each used a single Status
exchange and a single GRAFT. The second proposal advanced the head to
15,982,658 with three retained blocks and 192 verified sidecars including
the anchor. The test checked both descendants against pinned state roots
and the signed SSZ inputs. Columns came from the local archive.

## Public mainnet observations

On December 30, before support for peer-initiated streams, a public peer authenticated and negotiated Yamux and Status v2. It reset the stream before the requester accepted a Status chunk.

With control streams enabled, a run using a fixed `--current-slot` decoded Status and rejected the advertised range. A run using `--wall-clock` passed Status and received a range of signed blocks. A stream send failed during RPC negotiation for the first `DataColumnSidecarsByRoot` request. The cause remains unknown. None of these runs published a checkpoint or demonstrated a complete public sync.

A subsequent [public mainnet replay](results/mainnet-15976065-native.json) used the same authenticated peer for Status and signed blocks. It used `--wall-clock --slots-per-request 64` and a separate [HTTP column source](RANGE-CLI.md#fetch-columns-from-a-beacon-api). The requester verified 33 signed blocks and 1,728 sidecars. The saved checkpoint at slot 15,976,065 matched the reference file byte for byte. The operator supplied the start and target roots. Execution, peer-only availability and independent head selection remain unverified in this run.

Two [subsequent signed finality runs](results/mainnet-15983424-native.json) used `--wall-clock --slots-per-request 96`, `--finality-source` and `--column-source`. Both HTTP options pointed to PublicNode. The requester authenticated the same native peer on each run. A fresh process loaded the first output to start the second range. Neither command specified target roots. The [saved states](RESULTS.md#native-mainnet-blocks-and-signed-finality) matched the HTTPS follower.

In separate runs with `--peer-finality`, the peer supplied a verifiable finality update but the first block request ended in a Yamux stream reset or GOAWAY. The requester accepted zero block chunks in both cases and wrote no checkpoint. A further diagnostic run from 15,983,424 with Goodbye support observed a Yamux reset with value zero and no Goodbye reason. The cause is undetermined. The successful runs above used separate invocations with explicit HTTP sources. The requester never downgrades verification on a failed connection.

### Discovered peers through slot 15,985,120

Earlier attempts at a newer checkpoint ended with a TCP timeout or
Goodbye reason 0 before any block chunks arrived. Neither produced a
checkpoint. A second mainnet seed returned 16 discovery records. Four
new TCP candidates passed the fork and identity checks. The requester
used two of those peers in [consecutive runs](results/mainnet-15985120-native.json).

| Start | Finalized target | Source of signed finality | Participants | Native blocks | HTTP columns |
| ---: | ---: | --- | ---: | ---: | ---: |
| 15,985,024 | 15,985,088 | PublicNode | 508 | 64 | 3,584 |
| 15,985,088 | 15,985,120 | Same libp2p peer as blocks | 507 | 32 | 1,920 |

The second process loaded the first output and selected a different
peer. It requested Status, a finality update and a block range from
that peer. Both runs used the first eligible candidate and needed no
handoff. Neither recorded a subscription frame. Each target
root agreed with a separate signed HTTP follower and the saved state
matched a Sigma Prime checkpoint download byte for byte. The two runs
used PublicNode for columns, with 64 verified per blob-bearing block.
They did not run an Engine, participate in a gossip mesh or select the
unfinalized head.

### Peer-supplied mainnet columns

The first long attempts with `--peer-finality --column-indices custody`
ended during column retrieval. One peer sent Goodbye reason 3 after 13
chunks. Two others sent reason 129 while opening or reading a column
stream. A separate connection ended at Status. None of these attempts
published a checkpoint.

In a [two-block run](results/mainnet-15985472-custody.json) one newly
discovered peer supplied Status, the signed finality update, the blocks
at 15,985,471 and 15,985,472 and 128 sidecars. Its signed node record
advertised all 128 custody groups. The requester chose indices 0 through
63, verified 448 cell proofs and checked the finality signature from 508
committee members at 15,985,539. It used no HTTP data source during
this short range.

The start state at 15,985,470 came from replaying 29 signed blocks from
PublicNode after the checkpoint at 15,985,440. Its block and state roots
matched the historical roots in the separately verified 15,985,472 state.
The native run selected its own finalized target. Its output matched both
the signed HTTP follower and the Sigma Prime SSZ download byte for byte.

The next process loaded that output for a longer range. The same peer
sent Goodbye reason 129 during column retrieval. The original state
digest was unchanged. The requester published no new checkpoint or
archive files. The HTTP follower reached 15,985,504 with 505 participants,
and its output matched a separate Sigma Prime state download. Sustained
native sync, execution and live unfinalized fork choice remain open.

In longer public tests with column windows of 8 or 16 slots, two peers ended
the stream with Goodbye reason 3 after 75 and 358 chunks respectively.
Two others sent Goodbye reason 129 before the first column chunk.
Three further connections failed at TCP or Noise negotiation. The
requester left no state or archive files in any of the seven runs.
Another peer sent Goodbye reason 129 during Status before a four-slot
attempt could retrieve data. The separate signed HTTP follower reached
15,985,632 with 506 participants. Its output matched the independent
Sigma Prime state byte for byte.

In a [four-block public run](results/mainnet-15985696-custody.json),
the requester used two candidates from a [three-seed lookup](results/mainnet-15985696-discovery.json)
with `--peer-finality --wall-clock --column-indices custody --column-range-slots 4 --retry-ranges`.
The first peer supplied a finality update signed by 504 participants
at 15,985,784. It served all four blocks and 256 sidecars. The client
checked 2,112 cell proofs. The five exchanges were two Status requests,
one proof, one block range and one column range. No retry was needed.

The anchor at 15,985,692 came from 27 signed blocks after 15,985,664
via PublicNode. Both anchor roots matched the history of the independently
verified 15,985,696 state. The native output matched the signed HTTP
follower and a Sigma Prime state download byte for byte. This short
transfer did not check execution or establish sustained peer sync.

A separate process resumed from that exact file with two fresh candidates
and an eight-slot column window. The attempt ended with Goodbye reason
129 during column retrieval. It published no checkpoint or archive files
and the original digest was unchanged. The signed HTTP follower advanced
to 15,985,728 with 505 participants and matched the independent state.

## Checked replays

Run the unit tests and build the [Go responder](../tests/libp2p_native.go) using the pinned Prysm dependency graph. The December 30 GCP runs used Go 1.26.10 and go-libp2p v0.55.0. The Go host terminates transport on loopback, records method IDs and connection numbers and forwards requests to a separate C++ archive responder.

```sh
make -j4 test-libp2p orb-tests
make build/libp2p-native PRYSM=../eth-cl-refs/prysm
python3 -B tests/libp2p_replay.py build "$START" "$EXPECTED" "$RANGE" \
  --anchor-root "$START_STATE_ROOT" --target-root "$BLOCK_ROOT" \
  --state-root "$POST_STATE_ROOT" --slot "$TARGET_SLOT" --fork-id "$FORK_ID" \
  --setup "$SETUP" --columns "$RANGE/columns" --checkpoint next.ssz --reciprocal
```

Use a saved [archive range](ARCHIVE.md) with the expected manifest and columns. Supply the ENR fork ID as 16 bytes of hex without the prefix. The mainnet runs used `8c9f62fe0700000000b7070000000000`. The [driver](../tests/libp2p_replay.py) checks each connection, method sequence, block and sidecar counts, peer ID and final SSZ bytes.

With `--reciprocal` the Go host holds the first Status request while it opens streams back to the C++ requester on the same connection. It checks Identify and libp2p Ping, then sends Ethereum Status, Ping and Metadata requests concurrently. The host compares the Identify key with the Noise peer identity, checks the protocol list and verifies the returned bytes before forwarding the original Status. The stream counts below include only the C++ requester's outbound archive RPCs.

| Mainnet replay | Transport | Signed blocks | Sidecars | Cell proofs | Outbound streams |
| --- | --- | ---: | ---: | ---: | ---: |
| 15982592 → 15982656, `--by-head --mplex` | IPv4, Mplex | 64 | 3,520 | 25,408 | 60 |
| 15982656 → 15982688, `--ipv6` | IPv6, Yamux | 32 | 1,792 | 14,656 | 31 |

The second process loaded the first checkpoint and connected to a new identity. Both checkpoints matched the independent SigP states byte for byte. The [original transport record](results/mainnet-15982688-libp2p.json) predates the reciprocal checks and links to the [earlier proof and capture](results/mainnet-15982688-finality.json). The earlier follower checked sync committee finality. The transport replay used those trusted roots, archived mainnet data and no execution client.

In a [separate comparison](results/mainnet-15982688-column-range.json),
both modes fetched blocks by range in 16-slot requests. Each used the same
binaries, archives, reciprocal checks and three replay threads. The second
process resumed the first output in each mode. Both reproduced the two
Sigma Prime states and checked 5,312 sidecars and 40,064 cell proofs.

| Transport | Column window | Column requests by root → by range | All outbound streams | Peak buffered SSZ bytes |
| --- | ---: | ---: | ---: | ---: |
| IPv4 Mplex | 16 | 55 → 4 | 60 → 9 | 5,008,346 → 16,859,654 |
| IPv6 Yamux | 8 | 28 → 4 | 31 → 7 | 5,738,481 → 12,164,337 |

To repeat, use the command above with `--threads 3` and either `--mplex`
or `--ipv6`. Run once with the defaults and again with
`--column-range-slots 16` or `--column-range-slots 8` respectively.
Batching saved 75 of 83 column requests on loopback at the cost of
more buffered data. These counts measure RPC traffic and SSZ buffering.
They do not measure process RSS, elapsed time or public network throughput.

The GCP loopback runs with reciprocal checks passed all three groups.

* Four replays of the 39-block devnet history under AddressSanitizer and UndefinedBehaviorSanitizer covered Yamux and Mplex over both IPv4 and IPv6.
* The two archived mainnet ranges above repeated successfully with KZG verification across the restart through slot 15,982,688.
* All six [Orb runner suites](ORB-TESTS.md#verified-coverage-on-december-30-2026) passed, including paired execution against a disposable Bogota-capable `eth-cpp`. The column test checked each request hash and both payloads at slots 7813 and 7814 using 128 sidecars per run.
