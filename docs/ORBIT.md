# Orbit devnets

## Orb devnet 2 checkpoint inspection

On January 1, 2027 before genesis, the public [slot 0 header](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/0)
matched the C++ state and block roots for all 45,216 genesis validators.
The [published network files](https://github.com/ethpandaops/ethereum-devnets/tree/b796790f986737f3c8541eaf0f2171c2e4fd3980/networks/orb/devnet-2/config/network-config)
use the [Orbit measurements v1.7.5 schema](https://github.com/ethereum/consensus-specs/blob/3da78e0f1886539ed991758d1f278d6370a19f4d/specs/izar/beacon-chain.md).
The two Orb networks share execution chain ID 708091751. Devnet 2 activates
Izar version `0xa0335060` at genesis, uses 64 PTC seats and moves validator
deposits to the last field of the state. The offline test pins the input
digests and requires byte-identical re-encoding. The optional execution
check also needs the published `genesis.json` and an
[eth-cpp with named devnet support](https://github.com/alt-research/eth-cpp/commit/d362f7f1c061a51560e2c6d395ee3b66190810f9).

```sh
python3 -B tests/orb2_checkpoint.py build/beacon "$network_config"
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/orb2_checkpoint.py build/beacon "$network_config" --execution "$eth_cpp"
python3 -B tests/public_devnet_checkpoint.py build/beacon orb-devnet-2 "$network_config/config.yaml"
```

On GCP, the second command started eth-cpp with `--devnet orb-devnet-2`
and reopened its database. Both times the execution genesis hash matched
the consensus state's `latest_block_hash` of
`0x74e07e53738298628622b93e4fcda6da1652115b66bd4ac71674ad230e3c21bc`.
The test used eth-cpp binary SHA-256
`7920a77a5b356965090a2e3d22fc52bd42d8e29430237167ce713848dfa17ebd`.
This command checks genesis and restart only.

The third command checks the latest public finalized checkpoint against
the header and re-encodes its state. It does not replay intervening blocks.
The C++ unit suite checks the nine-field execution request layout and
Engine tags for legacy builder deposits (3), validator deposits (7) and
new builder deposits (8). It also exercises core rotation, hold epochs
and stake-based churn. The public configuration rotates every two epochs
from 4,096 to 19,456 core seats over 16 steps.

Unit tests apply the new validator and builder deposits and check that
legacy refunds and pending payments share half the withdrawal slots.
The builder sweep reserves outstanding debt even when the corresponding
payment will be included in a later payload. Tests also check proposer
selection, PTC seats, reward eligibility and the 1,600-signature vote cap.
Orb 2 retains the fork-choice and gossip pause on attester slashings from
epoch zero. Its attestation budget counts only votes.

## Orb devnet 2 signed replay

The client selects Bogotá at genesis for the pinned Orb 2 network,
including Engine `newPayloadV6`. The paired test checks the public
genesis, starts an empty eth-cpp database and follows a finalized header
by root. The header comes from the public Beacon API. Signed replay
verifies its ancestry and state transitions. Supply a specific finalized
slot to bound the work from genesis.

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/public_devnet_checkpoint.py \
  build/beacon orb-devnet-2 "$network_config/config.yaml" --setup "$setup" \
  --execution "$eth_cpp" --execution-genesis "$network_config/genesis.json" \
  --end-slot 64 --verify-archive
```

The GCP run through [slot 64](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/64)
verified 64 blocks and 64 envelopes. The eth-cpp valid block counter
increased by 64. Execution head remained at 63 across restart because
the last bid still needed a child. The public state matched both the
live run and the offline replay byte for byte (SHA-256
`8e0a89cd9e14bb81da26ecc4ffaf9aa2e4bb9723a76d57e145acda8a9cfd870d`).
This range had no blobs.

Using `--end-slot 191` covers two missed slots and checks execution
against the [eth-cpp peer replay through height 188](https://github.com/alt-research/eth-cpp/blob/ef252b47b10fed8e6ea5dada65143c139585b11a/docs/orb-devnet-2-peer-188.json).
The C++ clients verified 189 signed blocks and executed 189 envelopes.
Height 189 still needed a child, so the canonical comparison ends at
188. Across restart, both the ordered transaction hash digest and the
totals matched the peer replay. That covers 1,876 transactions and
660,801,332 gas. Both runs finalized execution height 95. The peer
reported safe height 127 while this single-branch replay conservatively
used 95. The [slot 191](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/191)
public state and both local outputs matched SHA-256
`cf0c1e55a0a11127354f124fb141be1b40326389315930da7beb3c8fc83d703b`.
There were no blobs in this range.

On January 1, 2027, the public head was 664 when the test selected
the [finalized header at 576](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/576).
The [paired run from genesis](results/orb-2-576-paired.json) checked
574 signed blocks, 574 envelopes, 9,600 columns and 70,016 cell proofs.
Eth-cpp executed heights 1 through 574. The last bid still needed a
child. After restart, latest was 573 and safe and finalized were 509.
Canonical payloads contained 61,075 transactions and used 17,638,440,252
gas. Offline archive replay and the public SSZ state matched SHA-256
`9ae43b9e85b4e32c4204c3999cd5aee5f842aed4f1567e5f57e4f2bffb22cd5c`.

A [fresh replay from genesis](results/orb-2-736-paired.json) reached
[finalized slot 736](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/736)
when the sampled head was 817. The clients checked 734 signed blocks,
734 envelopes, 13,568 columns and 100,224 cell proofs. Eth-cpp executed
734 payloads. After restart, latest was 733 and safe and finalized were
669. Canonical blocks covered 88,790 transactions and 25,464,086,212 gas.
The offline archive and public state matched SHA-256
`7473d6d5fc09aeab40dab75b55504c58629e039ff29c293c8ae8f0165d8b5227`.
These totals include the earlier prefix.

With a sampled head of 966, the [next replay](results/orb-2-896-paired.json)
reached [finalized slot 896](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/896).
From genesis, the clients verified 894 blocks, 894 envelopes, 17,856 columns
and 131,072 cell proofs. Eth-cpp executed 894 payloads. After restart,
latest was 893 and safe and finalized were 829. Canonical blocks included
116,476 transactions using 33,277,033,809 gas. Archive replay and the
public state matched SHA-256
`c55bebcbb44d6b01250c3ef4e1f23d9d4c78392b12014ba8f6265ab7f9dbc765`.

The [replay to slot 1,024](results/orb-2-1024-paired.json) started at
genesis when the sampled head was 1,116. The pair checked 1,022 signed
blocks, 1,022 envelopes, 21,120 columns and 155,072 cell proofs. Eth-cpp
executed 1,022 payloads including the previously checked prefix. After
restart latest was 1,021 and safe and finalized were 957. The canonical
branch contained 139,142 transactions using 39,707,479,554 gas. Offline
replay matched the public state byte for byte, SHA-256
`ee985d1106c60a23cc1d12b11cee500e11f0b94b3bd11935abdb845c18b16d2c`.

Omit the two execution options and `--end-slot` to replay the latest
finalized epoch with consensus and column checks only. The test requires
the pinned KZG setup. Without `--setup` the Orb command only inspects
the checkpoint. Posting attestations is outside these tests.

### Public Orb 2 native peer replay

The [API replay from genesis](results/orb-2-1120-paired.json) reached
finalized slot 1,120 at a sampled head of 1,192. The CL checked 1,118
blocks, 1,118 envelopes, 23,488 columns and 173,568 cell proofs.
Eth-cpp executed 1,118 payloads. The canonical branch included 155,610
transactions using 44,367,468,856 gas. After restart latest was 1,117
and safe and finalized were 1,053.

For the live peer test, `beacon-peers` imported the signed ENR from
the [public node](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/node/identity).
Its fork matched at epoch 37. Empty syncnets excluded this Prysm peer
from automatic selection, so we selected the authenticated peer ID
explicitly with `--peer-cache` and `--peer-id`, keeping `--wall-clock`,
`--column-indices custody` and `--require-columns` enabled. The peer
completed Status and advertised 136 topic subscriptions. A first
consensus-only pass from 1,116 checked four blocks, five envelopes and
128 columns. Its output matched the public and API replay states at
1,120 with SHA-256
`e23dea84eaceb5713bf99d4ef789d10458202b14bbe72c05e6b6dd076afa28b1`.

The [paired native run](results/orb-2-1152-native.json) used that SSZ
and a copy of the closed execution database. With the public head at
1,216, the public API supplied the finalized target roots for
[slot 1,152](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/1152).
The same peer served 32 blocks, 33 envelopes and 704 columns over
17 exchanges including 11 column requests. Eth-cpp executed all 33
payloads including the anchor overlap. Latest advanced to 1,149.
Safe and finalized stayed at 1,053 because the short archive lacked
the earlier checkpoint history. After restart the hashes matched
public RPC at those heights. Offline replay reproduced the public SSZ
with SHA-256
`52d3e845e6ee8f5a4dfd37e7dc0eae85a5763483aadd66f7385b54a5f69f851a`.
Both peer sessions closed after replay. Independent head selection,
continuous peering and validator duties remain untested here.

The [next public peer session](results/orb-2-1184-native.json) started
from 1,152 with the prior two archive ranges available. It reached
[finalized slot 1,184](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/1184)
when the sampled head was 1,269. The peer supplied 32 blocks, 33 envelopes
and 1,088 columns over 23 exchanges. Eth-cpp executed 33 payloads. This
time the CL could recover the earlier finalized execution hash from the
archive. Latest advanced to 1,181 and safe and finalized advanced from
1,053 to 1,117. The labels survived restart and matched public RPC at
those heights. The CL output matched the public SSZ.

### Resume Orb 2 execution from a snapshot

The [paired HTTP resume](results/orb-2-1216-resume.json) used the
closed database from that peer run and the public state at 1,184.
The public head was 1,283. The CL verified 32 blocks, 33 envelopes,
768 columns and 6,656 cell proofs through [finalized slot 1,216](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/1216).
Eth-cpp executed heights 1,182 through 1,214 including one overlap.
Latest advanced to 1,213 and safe and finalized remained at 1,117.
The canonical interval contained 4,861 transactions using 1,381,276,160
gas. Restart preserved the labels and transaction digest. The hashes at
both sets of label heights matched public RPC. The downloaded state and
offline archive replay matched SHA-256
`88ef3cd8994dad9fe90355d5344dfc9cb81b8b485dd0e38bc914660405096516`.

From 1,216 a native column request ended with Goodbye 129. An isolated
[HTTP replay to 1,344](results/orb-2-1344-resume.json) then checked 128
blocks, 129 envelopes, 3,328 columns and 24,256 cell proofs, including
offline archive verification. Eth-cpp executed heights 1,214–1,342.
Latest advanced to 1,341 and safe and finalized to 1,277. All three
labels survived restart and matched public RPC.

A [new public libp2p session](results/orb-2-1376-native.json) used
that snapshot and the [finalized 1,376 header](https://beacon.orb-devnet-2.ethpandaops.io/eth/v1/beacon/headers/1376)
when head was 1,450. The peer served 32 blocks, 33 envelopes and 832
columns. Eth-cpp executed all 33 payloads. Latest reached 1,373 and
safe and finalized reached 1,309. Restart preserved the public execution
hashes, and the C++ post-state matched the public SSZ byte for byte.
This was a bounded join without validator duties.

The next [HTTP resume](results/orb-2-1472-resume.json) from 1,376
reached 1,472 at sampled head 1,567. It verified 95 blocks, 96 envelopes,
2,368 columns and 18,816 cell proofs. Eth-cpp executed 1,374–1,469.
The archive reproduced the public state. Latest reached 1,468 and
safe and finalized reached 1,405.

From that snapshot a [native peer](results/orb-2-1504-native.json)
served another 32 blocks, 33 envelopes and 960 columns to finalized
slot 1,504. The observed head was 1,579. Eth-cpp executed all 33
payloads. Latest reached 1,500 and safe and finalized reached 1,437.
The post-state matched the public SSZ and the restarted execution hashes
matched public RPC at both heights.

The [next HTTP replay](results/orb-2-1632-resume.json) reached finalized
slot 1,632 from 1,504 at head 1,723. It verified 128 blocks, 3,200 columns
and 24,896 cell proofs. Eth-cpp executed 129 payloads at heights
1,501–1,629. After restart, latest was 1,628 and safe and finalized were
1,564. The archive reproduced the public beacon state.

From that snapshot a [public libp2p peer](results/orb-2-1664-native.json)
served 32 blocks, 33 envelopes and 1,024 columns through finalized slot
1,664 at sampled head 1,737. Eth-cpp executed all 33 payloads. The final
SSZ matched the public state byte for byte. Public RPC confirmed latest
at 1,660 and safe and finalized at 1,596 after restart. The public beacon
endpoint supplied the target roots. No validator duties ran in this test.

The [HTTP continuation to 1,696](results/orb-2-1696-resume.json)
at head 1,766 exercised `--verify-public-el`. It verified 31 blocks,
448 columns and 4,672 cell proofs. Eth-cpp executed all 32 envelopes.
Public RPC confirmed chain ID 708091751, genesis and execution hashes
at 1,596, 1,660 and 1,691. Latest advanced to 1,691 while safe and
finalized stayed at 1,596.

The [resume from 1,696 to 1,792](results/orb-2-1792-resume.json)
checked 96 signed blocks, 2,624 columns and 20,416 cell proofs at
sampled head 1,866. Eth-cpp executed 97 envelopes from height 1,692
through 1,788. Latest was 1,787 and safe and finalized were 1,723.
Public RPC confirmed the restarted hashes. The offline archive
reproduced the public SSZ.

From that checkpoint a [public libp2p peer](results/orb-2-1824-native.json)
served 32 blocks, 33 envelopes and 768 columns through finalized slot
1,824. The public beacon service supplied the target roots at sampled
head 1,888. Eth-cpp executed all 33 payloads. Latest reached 1,819 and
safe and finalized reached 1,755. Public RPC matched both heights after
restart and the final beacon state matched the public SSZ byte for byte.

At head 2,015 the [HTTP resume through finalized slot 1,952](results/orb-2-1952-resume.json)
used the paired state at 1,824. C++ verified 128 blocks, 3,328 columns
and 25,216 cell proofs. Eth-cpp executed 129 envelopes at heights
1,820–1,948. After restart, latest was 1,947 and safe and finalized
were 1,883. Public RPC confirmed both hashes. Offline archive replay
reproduced the public beacon state.

With the resulting checkpoint the [native requester](results/orb-2-1984-native.json)
connected to a public Orb 2 peer at sampled head 2,048. The peer
supplied 31 blocks, 32 envelopes and 576 columns through finalized slot
1,984. The public beacon endpoint supplied the target roots and a
byte-identical state for comparison. Eth-cpp executed all 32 payloads.
After restart latest was 1,978 and safe and finalized were 1,915.
Public RPC confirmed both hashes.

The [next session](results/orb-2-2016-native.json) ran the updated
signer cache through finalized slot 2,016 at head 2,080. The peer
served 32 blocks, 33 envelopes and 640 columns. Eth-cpp executed all
33 payloads. After restart latest was 2,010 and safe and finalized
were 1,947. The state bytes and execution hashes matched public data.

The [run through finalized slot 2,048](results/orb-2-2048-native.json)
started at 2,016 with a sampled head of 2,112. A public peer supplied
31 blocks, 32 envelopes and 768 columns. Eth-cpp executed 32 payloads.
After restart latest was 2,041 and safe and finalized were 1,978.
Public RPC confirmed the pre- and post-restart heights. A separate
offline replay checked 7,168 cell proofs and reproduced the same SSZ.

The [HTTP checkpoint at 2,080](results/orb-2-2080-resume.json) extended
that snapshot with 32 signed blocks and 33 eth-cpp executions. An offline
archive check reproduced the state with 832 columns and 5,760 cell proofs.

The previous pinned peer and a refreshed identity both failed Noise
negotiation. We switched to signed records from the public beacon node's
connected peers. One batch disconnected during column retrieval. A
[fresh batch](results/orb-2-2144-native.json) yielded a native session to
finalized slot 2,144 at sampled head 2,239. One peer supplied 64 blocks,
65 envelopes and 1,728 columns without a column retry. Eth-cpp executed
all 65 payloads. After restart, latest was 2,137 and safe and finalized
were 2,073. The public execution hashes and exact public beacon state
matched. An independent offline replay verified 12,224 cell proofs and
reproduced the same state. These are bounded checkpoint runs. The public
beacon node supplies the target and finality.

The [HTTP continuation through 2,240](results/orb-2-2240-resume.json)
sampled head 2,322. It verified 96 blocks, 2,176 columns and 18,048
cell proofs. Eth-cpp executed 97 payloads at heights 2,138–2,234.
Latest was 2,233 and safe and finalized were 2,169 after restart.
Public execution hashes and archived replay state bytes matched.

The [next native peer session](results/orb-2-2272-native.json) reached
2,272 at head 2,349 using one of 39 signed records. The peer delivered
32 blocks, 33 envelopes and 640 columns. Eth-cpp executed all 33 payloads
and retained latest 2,265 and safe and finalized 2,201 after restart.
Public CL and EL comparisons passed. Offline replay checked 6,080 cell
proofs and produced the same state bytes.

With 24 identities already reserved, the next native pool had
insufficient remaining custody coverage. A [separate HTTP replay](results/orb-2-2304-resume.json)
reached 2,304 at sampled head 2,389. It checked 32 blocks, 576 columns
and 5,120 cell proofs. Eth-cpp executed 33 payloads. After restart latest
reached 2,297 while safe and finalized remained 2,201. The public
execution hashes and archive replay matched.

The [HTTP continuation through 2,400](results/orb-2-2400-resume.json)
sampled head 2,469. It verified 96 signed blocks, 2,688 columns and
20,736 cell proofs. Eth-cpp executed 97 payloads at heights 2,298–2,394.
After restart latest reached 2,393 and safe and finalized reached 2,329.
The public execution hashes and offline replay state bytes matched.
At finalized slot 2,432, the next native attempt used 36 signed records.
With the 24 previous reservations excluded, the remaining peers did
not cover 64 columns. No range was committed from that attempt.

The [next HTTP resume through 2,464](results/orb-2-2464-resume.json)
sampled head 2,528. The build with shared validator pages checked 64
signed blocks, 1,408 columns and 11,392 cell proofs. Eth-cpp executed
65 payloads at heights 2,394–2,458. Latest reached 2,457 and safe and
finalized reached 2,393 after restart. Public hashes and offline replay
state bytes matched.

The [HTTP resume from 2,464 through 2,560](results/orb-2-2560-resume.json)
sampled head 2,644. C++ verified 96 signed blocks, 2,176 columns and
18,880 cell proofs. Eth-cpp executed 97 payloads at heights 2,458–2,554.
After restart latest was 2,553 and safe and finalized were 2,489.
Public execution hashes and offline replay state bytes matched.

The separate native retry had 38 signed records and insufficient coverage
after the previous 24 reservations. Combining caches left eight eligible
unreserved peers. The three consensus bootnodes in the public
[devnetctl file](PEER-DIRECTORY.md) passed signature checks but timed out
during UDP discovery. This retry did not advance the native checkpoint.

Two subsequent HTTP attempts from 2,560 stopped at slot 2,563. The
public API returned only 14 of the first 64 columns and 12 of the
other 64. Those 26 columns alone cannot reconstruct a blob. No failed
database was reused. The same block's full blob endpoint supplied all
ten blobs. With [blob recovery](COLUMN-SYNC.md#rebuild-from-full-blobs)
the follower kept the 14 returned columns byte for byte and rebuilt
the 50 missing indices from the signed commitments and blob data.

The [paired retry through 2,656](results/orb-2-2656-resume.json)
sampled head 2,722. It verified 96 signed blocks and used 274 full blobs
to reconstruct 1,500 of the 1,920 selected sidecars across 30 slots.
The full selection passed 17,536 cell proof checks. Eth-cpp executed
97 payloads at heights 2,554–2,650. After restart latest was 2,649
and safe and finalized were 2,585. The public execution hashes and
offline archive replay matched. This was HTTP recovery with local
execution. The sidecar count includes reconstructed data.

The [next HTTP resume](results/orb-2-2688-resume.json) reached finalized
slot 2,688 at sampled head 2,770. It checked 32 signed blocks, 896
selected columns and 6,976 cell proofs. Eth-cpp executed 33 payloads
at heights 2,650–2,682. Restart preserved latest 2,681 and safe and
finalized 2,585. Offline archive replay and public execution hashes matched.

The [native session through 2,720](results/orb-2-2720-native.json)
started from that closed snapshot at sampled head 2,792. Of 48 eligible
TCP peers, one provider served 32 signed blocks, 33 envelopes and 704
columns in 17 exchanges including Status. Eth-cpp executed all 33
payloads. After restart latest was 2,713 and safe and finalized were
2,649. The public API supplied the target and comparison state. The
checkpoint bytes and public execution hashes matched.

The [second native session](results/orb-2-2752-native.json) used a
different peer to advance from 2,720 to 2,752 at sampled head 2,832.
It verified 32 signed blocks and 768 columns in 18 exchanges. Eth-cpp
executed 33 payloads and reopened at latest 2,745 with safe and finalized
2,681. Public checkpoint bytes and execution hashes matched again.
These were bounded sessions with public finalized targets. Neither ran
validator duties.

The next native attempt stopped before dialing because the remaining
peers could not cover 64 indices. The client kept all 43 prior reservations.
A separate [HTTP run to 2,784](results/orb-2-2784-resume.json) started
from the closed 2,752 snapshot at sampled head 2,874. C++ checked 32
signed blocks and 6,976 cell proofs across 1,088 columns, including 850
reconstructed from blobs. Eth-cpp executed 33 payloads at heights
2,746–2,778. Restart preserved latest 2,777 and safe and finalized
2,681. Offline archive replay and public execution hashes matched.

The [HTTP restart from 2,784 to 2,848](results/orb-2-2848-resume.json)
sampled head 2,938. C++ verified 64 signed blocks, 1,536 columns and
11,392 cell proofs, using blob recovery at 24 slots. Eth-cpp executed
65 payloads at heights 2,778–2,842. After restart, latest was 2,841
and safe and finalized were 2,777. All 9,165 canonical transactions,
public execution hashes and the offline replay state matched.

For the [native restart to slot 2,912](results/orb-2-2912-native.json)
the public beacon service supplied the finalized target at sampled
head 3,006. A fresh directory contained 38 compatible TCP identities.
One peer supplied 64 signed blocks, 65 envelopes and 1,024 columns
over libp2p, with one Status request and 26 total exchanges. Eth-cpp
executed all 65 payloads. After restart latest was 2,905 and safe and
finalized were 2,841. The state bytes and public execution hashes
matched. This run checked a bounded finalized interval and did not
establish independent fork choice at head.

The [next native run](results/orb-2-3008-native.json) resumed at
2,912 and reached finalized slot 3,008 at sampled head 3,087. After
two Status requests the client obtained 96 signed blocks, 97 envelopes
and 2,368 columns from a new peer. Eth-cpp executed all 97 payloads.
Restart preserved latest 3,001 and safe and finalized 2,937. The public
state bytes and the five checked execution hashes matched.

The [subsequent native run](results/orb-2-3136-native.json) reached
finalized slot 3,136 at sampled head 3,225. The first peer sent Goodbye.
A second supplied 128 signed blocks, 129 envelopes and 2,816 columns.
Eth-cpp executed all 129 payloads. After restart, latest was 3,129 and
safe and finalized were 3,065. The public state bytes and all five
sampled execution hashes matched.

On a subsequent restart from 3,136 the first peer sent Goodbye and
the second reset the by-root column stream before the first chunk.
The client stopped without publishing a new checkpoint. Two more
public lists yielded no eligible unreserved providers. The second
included 25 consensus TCP peers but only 13 with suitable custody
metadata, all already reserved. The runner now checks signed custody
records against the attempt log before copying the database. The
new [disconnect recovery](RANGE-CLI.md#fill-gaps-in-by-root-column-responses)
passed a signed Fulu fixture. A public Orb recovery remains unverified.

A [separate HTTP restart](results/orb-2-3264-resume.json) from 3,136
reached finalized slot 3,264 at sampled head 3,340. The C++ client
verified 128 blocks, 2,688 columns and 25,024 cell proofs. Eth-cpp
executed 129 payloads through height 3,258. After restart the latest
canonical height was 3,257 and safe and finalized were 3,193. All
five sampled public execution hashes matched. Offline replay produced
the same state bytes.

The [following HTTP restart](results/orb-2-3296-resume.json) reached
finalized slot 3,296 at head 3,380. It verified 32 blocks, 896 columns
and 8,192 cell proofs. Eth-cpp executed 33 payloads. After restart,
latest was 3,289 and safe and finalized stayed at 3,193. All four
public execution hashes and the offline state matched.

When fresh signed custodians appeared, the [native client](results/orb-2-3360-native.json)
resumed from 3,296 and reached finalized slot 3,360 at sampled head
3,447. It used one Status and 39 total libp2p exchanges to verify
64 blocks, 65 envelopes and 1,856 columns. No fallback was needed.
Eth-cpp executed all 65 payloads. Latest was 3,353 and safe and
finalized were 3,289 after restart. The public state bytes and four
sampled execution hashes agreed. The public Beacon API supplied the
target and peers. This run did not select a live head independently.

The next attempt from 3,360 stopped before dialing. Fresh TCP custodians
collectively advertised only four distinct columns. The runner now uses
`beacon-peers --role custody --custody-columns` to count the union for
unused peers before copying the execution snapshot and archive. On that
same peer list the check avoids a 2.1 GiB database copy and 1.1 GiB of
archive copies. The 64-column minimum is necessary but cannot guarantee
that peers will serve their advertised columns.

The [next HTTP restart](results/orb-2-3456-resume.json) used the same
3,360 anchor and reached finalized slot 3,456 at sampled head 3,534.
The client verified 96 blocks, 97 envelopes, 2,112 columns and 18,432
cell proofs. Eth-cpp executed heights 3,354 through 3,450. On restart
latest was 3,449 and safe and finalized were 3,385. Five public execution
hashes matched, and offline replay produced the same state bytes.

The [following HTTP run](results/orb-2-3520-resume.json) reached
finalized slot 3,520 at sampled head 3,613. Across 64 slots, 63 signed
blocks and 64 envelopes carried 1,216 columns and 10,176 cell proofs.
Eth-cpp executed heights 3,450–3,513. The reopened database had 9,539
canonical transactions in the interval, with latest at 3,512 and safe
and finalized at 3,449. The latest hash also matched the finalized
block in [eth-cpp's separate two-database check](https://github.com/alt-research/eth-cpp/blob/12f866e2151f33f66a88759623fda05c1d7f59bc/docs/orb-devnet-2-peer-3578.json).
The two observations used different chain tips.

The [next native run](results/orb-2-3616-native.json) resumed from
3,520 and reached finalized slot 3,616 at sampled head 3,685. The
public Beacon API supplied the target. One public libp2p peer supplied
96 signed blocks, 97 envelopes and 2,560 columns in 54 exchanges.
Eth-cpp executed 97 payloads. Its reopened database reported latest
3,608 and safe and finalized 3,544. The state bytes and all five
sampled execution hashes matched the public endpoints.
The latest execution hash at 3,608 also matched [eth-cpp's independent
finalized hash](https://github.com/alt-research/eth-cpp/blob/42be785a444fae830813ef2efe21e123e58f9187/docs/orb-devnet-2-peer-3675.json).

At the next attempt, fresh TCP peers advertised just 21 of the required
64 distinct columns. The native runner stopped before dialing.
A [separate HTTP restart](results/orb-2-3680-resume.json) reached
finalized slot 3,680 at sampled head 3,748. It checked 64 signed blocks,
65 envelopes, 1,536 columns and 12,800 cell proofs. Eth-cpp executed
heights 3,609–3,673. After restart, latest was 3,672 and safe and
finalized were 3,608. The interval contained 10,288 canonical transactions.
Four public execution hashes matched and the archived replay produced
the same SSZ bytes.

The [following HTTP restart](results/orb-2-3744-resume.json) reached
finalized slot 3,744 at sampled head 3,832. Two slots were empty. The
client verified 62 signed blocks, 63 envelopes and 10,944 cell proofs
across 1,344 columns. Eth-cpp executed heights 3,673–3,735. Latest
reopened at 3,734 and safe and finalized at 3,672. The interval contained
10,701 canonical transactions. All four public execution hashes matched,
and offline replay reproduced the public state bytes. With previously
contacted peers excluded, the live peer list still covered 21 columns.
Combining 30 signed directory captures raised coverage to 40 of 64.

Eight public discovery queries then returned enough signed records to
[cover all 128 indices](results/orb-2-3808-discovery.json). At join time
the connected list alone covered 18. The provider came from discovery
and was absent from the connected list. The [native restart](results/orb-2-3808-native.json)
used one new TCP identity and 34 libp2p exchanges. It verified 64 signed
blocks, 65 envelopes and 1,536 columns through finalized slot 3,808
at head 3,889. Eth-cpp executed all 65 payloads. Its database reopened
at latest 3,798 with safe and finalized at 3,734. The public state bytes
and four execution hashes matched. The public API still supplied the
target. The remaining 16 unreserved peers advertised all 128 indices.

The [second native restart](results/orb-2-3840-native.json) reused that
discovery snapshot and the same attempt log. The first fresh peer sent
Goodbye 129 at Status. A second peer served the range through finalized
slot 3,840 at sampled head 3,907. The client verified 32 signed blocks,
33 envelopes and 512 columns. Eth-cpp executed all 33 payloads. On
restart latest was 3,830 and safe and finalized were 3,766. All five
public execution hashes and the target state bytes matched.

The next peer sent Goodbye 3 before the first block reply. That run
committed no range. The requester now permits [one first-block retry](RANGE-CLI.md#fill-gaps-in-by-root-column-responses)
for a pinned target. A [new run from 3,840](results/orb-2-3936-native.json)
used a fresh provider that served all six block requests without a
retry. It reached finalized slot 3,936 at head 4,007, with 94 signed
blocks, 95 envelopes and 2,240 columns. Eth-cpp executed 95 payloads.
After restart latest reached 3,924 and safe and finalized reached
3,861. The public state bytes and all five public execution hashes
matched. The successful public run did not exercise the retry.

Two restarts lost their peers during column retrieval at slots 3,966
and 3,960. Neither published a checkpoint. The remaining 16 fresh
TCP peers advertised just 51 of the required 64 indices. In three
rounds, [17 discovery responses](results/orb-2-4000-discovery.json)
expanded coverage to 128 indices, with five peers each advertising
at least 64. The public node's connected list alone covered 18 at join.

One newly discovered peer served the [restart from 3,936 to 4,000](results/orb-2-4000-native.json)
at sampled head 4,088. The client verified 64 signed blocks, 65 envelopes
and 1,408 columns in 32 exchanges. Eth-cpp executed 65 payloads, reopened
at latest 3,988 and reported safe and finalized at 3,924. The public
state bytes and all four public execution hashes matched. The target
still came from the public Beacon API.

Run `python3 -B tests/verify_devnet_resumes.py` offline to check the
published Orb 2 and Hegotá 1 reports. The check follows execution labels
through native and HTTP restarts and compares hashes whenever a height
appears again. The live runners check the underlying SSZ and databases.

To repeat a native session, use a signed peer cache, an explicit peer ID
and a paired checkpoint. The [runner](../tests/orb2_native.py) copies the
closed database into a new private directory. Supply earlier archive
range directories with repeated `--history` options so fork choice can
resolve older safe and finalized checkpoints. The public beacon service
provides the finalized roots and comparison states. The peer supplies the
range data.

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/orb2_native.py build/range-sync \
  --config "$config" --setup "$setup" --anchor "$anchor" --resume-slot "$slot" \
  --peer-cache "$cache" --peer-id "$peer" --execution "$eth_cpp" \
  --execution-genesis "$genesis_json" --execution-snapshot "$chain_sqlite" \
  --snapshot-sha256 "$snapshot_sha256" --work-dir "$new_dir" --history "$range"
```

For automatic selection replace `--peer-cache "$cache" --peer-id "$peer"`
with `--public-peers build/beacon-peers --attempt-log "$attempts"`.
The runner imports the public node's identity and connected peers into
a fresh cache. It checks signed identities, the consensus fork at the
sampled head epoch and TCP availability in the records. Automatic
selection enables [by-root column retries](RANGE-CLI.md#fill-gaps-in-by-root-column-responses)
and [on-demand reservations](RANGE-CLI.md#exclude-previously-selected-tcp-peers).
The run to 3,616 reserved eight identities and used only one. With
on-demand reservations each peer enters the log before its first
exchange, leaving unused fallbacks eligible for the next restart.
The explicit peer mode also accepts `--attempt-log`.
Reuse the attempt log across runs to exclude previously reserved peers.
When connected peers lack enough distinct columns, automatic mode also
accepts `--discovered-enrs "$directory/peers.enr"` from
[custody-aware discovery](DISCOVERY.md#keep-signed-custodians-available-for-sync).
Use the same attempt log for discovery and sync, one command at a time.
The runner checks the connected peers' signed IDs before importing extra
records. The C++ directory then resolves sequences and conflicts and
applies the configured fork and custody filters to the combined set.
The report records the discovery file digest. `public_peer_records`
counts all compatible TCP identities after merging, including reserved
ones. The 64-column preflight counts only unreserved identities.
Add `--dial-timeout-ms 3000` to cap connection setup at three seconds
within the existing 45-second request budget.
Use a new work directory for each invocation.

For HTTP replay with an independent offline archive check, run

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/public_devnet_checkpoint.py \
  build/beacon orb-devnet-2 "$config" --setup "$setup" --verify-archive \
  --resume-slot 1184 --end-slot 1216 --execution "$eth_cpp" --verify-public-el \
  --execution-genesis "$genesis_json" --execution-snapshot "$chain_sqlite"
```

The [resume checks](HEGOTA-1.md#resume-from-a-paired-checkpoint) require
a closed snapshot at the starting slot. Omit `--end-slot` to use the
latest finalized target. A fresh run from genesis still needs an
explicit end slot. To repeat the recovery above, use the snapshot at
2,560 with `--resume-slot 2560 --end-slot 2656 --recover-blobs`.

### Orb 2 GossipSub and execution

The [paired mesh test](../tests/orb2_mesh_engine.py) fetches signed blocks
and envelopes for finalized slots 1 and 2 by root from the public API.
Build `beacon-forks` and the [Go peer](LIBP2P.md#loopback-checks-with-signed-blocks)
first. Each trial uses a fresh eth-cpp database.

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/orb2_mesh_engine.py \
  build "$network_config" "$eth_cpp" "$setup"
```

On both [Yamux and Mplex](results/orb-2-mesh-engine.jsonl), the Go
GossipSub router delivered both pairs on one authenticated loopback
connection. The C++ client selected the full branch at each slot.
Eth-cpp executed two payloads and retained both canonical blocks after
restart, with latest at 2, safe at genesis and finalized unset. Both
slots were blob-free. This test does not exercise live public gossip.

### Verifying a saved range

Use `beacon blocks --require-columns "$setup" --column-dir "$range/columns"`
with `--payload-dir "$range/envelopes"`, the starting state and ordered
block files. Column lists use unpadded decimal slot names such as
`21536.ssz`. Supply the same 64 indices used to record the range with
`--column-indices` if they differ from 0 through 63. For a blob-free range
use an empty directory. A delivered anchor bid needs its envelope and,
if it contains blobs, its columns. Missing or invalid required lists
prevent publication. In this mode an execution forkchoice update waits
for a child to confirm the bid.

## Orbit devnet 1 replay

On December 29, 2026, the two C++ clients agreed on **all 176 execution payloads** in the finalized prefix through beacon slot 192. The consensus client checked the signed chain from genesis. The execution client ran the transactions from its own genesis allocation. Each client used the corresponding published ethPandaOps data.

## Authenticated execution replay

The C++ client pair passed on the Apple Silicon Mac and the Linux x86-64 development VM. The VM used [eth-cpp at 442fe25](https://github.com/jiayaoqijia/eth-cpp/tree/442fe2544b7eeb82bfc03a1a47f07df913a71bf5) built with `-DBOGOTA=ON`. Its `serve --orbit` mode handles this genesis. Use a disposable database as in [the runner](../tests/orbit_engine.py).

```sh
python3 tests/orbit_engine.py build/beacon ../eth-c++/build/eth-cpp --jobs 6
python3 tests/orbit_engine.py build/beacon ../eth-c++/build/eth-cpp --jobs 6 --offline
```

With the original pinned execution client, all 176 `engine_newPayloadV5` calls received VALID and the expected hash. After `engine_forkchoiceUpdatedV4`, latest was execution height 176 and safe and finalized were 117. The finalized epoch-4 block at beacon slot 128 commits to its bid's parent hash. The runner checked the labels again after restarting eth-cpp and verified every canonical execution block against the CL trace. This measures interoperability on the pinned prefix. Live peer sync and the full Bogota draft are outside the test.

A newer local build based on [eth-cpp at 5886ce0](https://github.com/jiayaoqijia/eth-cpp/tree/5886ce02d9eeab7ee5f8b8989c0f6f5c0cca0990) passed the same authenticated replay and restart on the Mac. The working tree was under development. The tested executable had SHA-256 `c80982fea4b8cddcb0a8eb17c43b03c274603851aff1c935b26f537ae4c78117`. The [Bogota Engine API](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/bogota.md) uses `engine_newPayloadV6` with inclusion list transactions and `engine_forkchoiceUpdatedV5`. The historical importer has no locally collected list. It sends an empty array, null attributes and null custody columns and requires a matching valid hash and a true inclusion result. It does not collect or enforce live EIP-7805 transactions.

The EL genesis sets `bogotaTime` to zero. An explicit `--bogota-time 0` requires V6 even when a server omits the method. The default for this specific Orb chain allows the original V5 engine. Method advertisement alone cannot determine a fork's activation time on other chains.

### Native Bogota on Linux

The Linux x86-64 dev VM passed 14 paired suites with [eth-cpp e56b96b](https://github.com/jiayaoqijia/eth-cpp/tree/e56b96b54fd0dca4d60ae068eca723c913e7ae96), built with `-DBOGOTA=OFF -DETHCPP_SCCACHE=ON` and run with `ETHCPP_NATIVE_BOGOTA=1`. The executable SHA-256 was `336bbde1f997ca76b7904b7d22b0ac4fad9cbffa6a1def53e8fbd555c94c3e7e`. Each suite used disposable storage and loopback RPC. The input prefix is the same public archive used by the V5 tests.

Set `el` to the eth-cpp checkout and `cache` to the Orb prefix directory. Build the consensus runners with `make -j6 orb-tests`.

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tools/check-orb.py --build build \
  --cache "$cache" --execution "$el/build/eth-cpp" --bogota \
  --blob-fixture "$el/tests/blob.json" --devnet ../eth-cl-refs/devnet \
  --jobs 3 --threads 3 --only orbit_engine branch_replay build_payload \
  build_blob get_blobs availability_engine watch_retry orbit_pending \
  orbit_follow attestation_engine self_build range_engine head_engine resume_engine
```

### Follow and restart

To save intermediate checkpoints on a long replay, choose a later slot with a known finalized block. For example, starting from the checked state at 12,064, run

```sh
build/beacon follow --config "$ORB_CONFIG" --state-root "$ROOT_12064" \
  --source https://beacon.orb-devnet-1.ethpandaops.io --by-root \
  --finalized-slot 12288 --retry-root-reads --retry-envelopes --prefetch-envelopes 3 \
  --require-columns "$SETUP" --recover-columns --prefetch-columns 3 \
  --out state-12288.ssz state-12064.ssz
```

This example checks consensus and data availability with the Engine disabled. The source must report a canonical, finalized, execution-nonoptimistic header at exactly the requested slot. A missed slot cannot be a target. The client verifies the signed path back to the trusted state and checks both target roots. It relies on the source for finality. This option requires `--by-root`, `--state-root` and one primary source. It cannot be combined with `--watch` or `--verify-finality`. Keep each accepted state and pin its state root on the next invocation.

With `--retry-envelopes`, a one-shot replay waits 250, 750 and 2,000 ms before retrying a required parent envelope that returned HTTP 404. Each retry goes to the primary for the same root. A terminal 404 still leaves the envelope pending.

The separate `--retry-root-reads` option covers HTTP 500, 502, 503 and 504 during Beacon object reads by root. It tries [alternate sources](FOLLOW-PEERS.md) before waiting 250 and 750 ms for up to two retries. Watch mode with `--by-root` enables both policies. Invalid bytes and signature failures remain fatal.

The slot 96 restart precedes a nonzero execution checkpoint. The test checks that the CL sent zero safe and finalized hashes. Older eth-cpp builds return the genesis block for both labels. A newer build returns JSON null for both until an explicit checkpoint arrives. The test preserves the exact representation across failed batches, rejects RPC errors and still requires concrete labels after finalization.

After caching the inputs above, run these tests without external connections.

```sh
python3 -B tests/bogota_engine.py build/beacon --cache build/orb-devnet-1
python3 -B tests/orbit_follow.py build/beacon ../eth-c++/build/eth-cpp --jobs 6
python3 -B tests/orbit_pending.py build/beacon ../eth-c++/build/eth-cpp --jobs 6
```

The first command runs 62 checks with a loopback Engine, including activation at a payload timestamp, unsupported methods, malformed JSON-RPC replies, inclusion results, hash encoding and checkpoint preservation. The second serves the actual signed blocks and envelopes over a loopback Beacon API. It uses the real authenticated execution server, restarts both clients at slots 96 and 135 and restarts the execution client again at 192. The slot 135 checkpoint comes after the block at 128 that later finalizes. The archived block recovers its execution parent when that happens. Both client pairs passed.

In `follow`, a signed envelope may be available before the chain selects its payload. At slot 96 the EL head was 87, with 88 awaiting the child. The restarted follower rechecked the anchor envelope once its child arrived. At slot 192 the head was 175, with 176 pending and safe and finalized at 117. The final SSZ bytes matched the direct `blocks` replay, which explicitly selected the terminal envelope.

If the public Beacon API returns HTTP 404 for the final envelope, `follow` prints `pending_envelope SLOT ROOT`. The verified beacon state still commits to the bid and can be saved. The execution head remains at the last payload confirmed by a verified child. When a child arrives, the follower checks the referenced envelope if the child selected that bid. The same requirement applies after restarting `follow` from the saved SSZ, including when no Engine is configured. Missing required envelopes, invalid signatures, malformed responses and server errors stop the run and preserve the prior checkpoint. Resume `follow` from that checkpoint after the source recovers. Direct `blocks --payload-dir` imports still require the terminal envelope.

The third command exercises Orb slots 133–135 using a loopback source and an isolated execution database. A corrupted child cannot resolve the pending slot-133 bid. The valid slot-134 child skips it. The test then hides the included slot-134 envelope and checks that three restart modes refuse to advance until it is restored. These modes are consensus only, Engine validation and Engine validation with canonical head updates.

### Concurrent block downloads

`beacon follow` downloads one block at a time by default. Add `--prefetch 4` to overlap up to four block requests. Values from 1 to 8 are supported. The window stops at the source's finalized slot and the configured maximum gap from the last verified block. Each concurrent request has its own HTTP handle and can buffer up to 64 MiB. Choose a smaller window for constrained hosts and shared providers.

Downloads may finish in any order. The follower consumes responses in slot order and rechecks ancestry after any 404. Signatures, state transitions, envelope checks, Engine calls and checkpoint publication retain their serial ordering. Outstanding downloads can take until their HTTP timeout to finish during error cleanup.

`tests/network.py` holds back slot 1 until slot 2 has been served, then compares execution hashes and checkpoint bytes with the serial run. It also checks gaps, a missing block, a bad signature and a server failure. A separate loopback timing experiment injected 20 ms of latency per GET for 39 signed blocks and 24 envelopes with execution disabled. Across three alternating pairs the median fell from 2.204 seconds with one request to 1.124 seconds with four. All six outputs matched the saved checkpoint. Actual gains depend on server latency and throttling.

### Concurrent envelope downloads

For a finalized branch retrieved by root, add `--by-root --prefetch-envelopes 4` to `beacon follow`. The envelope window accepts 1 through 4 and defaults to 1. Each simultaneous HTTP read may buffer up to 64 MiB. The numeric block option `--prefetch` cannot be combined with `--by-root`.

With a window above one, the follower checks the downloaded block roots and uses each child's bid to plan the required parent envelopes. It also requests the terminal envelope and any selected bid still outstanding at the starting checkpoint. A skipped bid needs no download. Signature checks, transitions and Engine submissions proceed in chain order. A terminal 404 leaves the bid pending. An unavailable required envelope, invalid signature or server error aborts the advance. Earlier payloads may already have reached the Engine, but the failed advance issues no fork-choice update and publishes no checkpoint or archive range.

The [loopback follow test](../tests/orbit_follow.py) restarts at slot 96 and checks all 35 envelope requests through slot 135. It requires simultaneous requests for windows of 2, 3 and 4, then answers the last request in the first window before the others. At width 4 those slots are 96, 97, 99 and 100. The test records the order of authenticated calls to disposable eth-cpp, verifies that slot 133 is never requested and compares the resulting checkpoint and payload trace with serial replay. It also tests the width bounds, conflicting options, missing anchor, corrupt signature, server errors and terminal 404.

### Public network checks

The [live log](results/orb-live.txt) starts at the trusted beacon state for slot 7,488. Three runs of `beacon follow` processed 154 signed blocks and 152 signed payload envelopes over 160 slots. All three output files matched the public debug state API byte for byte at slots 7,520, 7,584 and 7,648. The last SSZ file had SHA-256 `b5e6cd7a9fa5032b19d7348d5f2e078b504354c414e0b289603a3737a2eece67`. This live run checked consensus and the local payload hash. The public source supplied branch selection and finality. No local execution client replayed those later slots.

The [keyless duty and vote checks](ORB-VALIDATOR.md) exercise the public validator API separately.

### Paired replay across the validator deposit

On December 29, 2026 UTC the Mac replayed a second, disjoint section of the [public Orb chain](https://orb-devnet-1.ethpandaops.io/). The starting consensus state came from the earlier verified follower. The starting execution database came from a local eth-cpp peer sync through height 7,424. The tested eth-cpp binary had SHA-256 `98c42fb38c8ce8416e29dcbc67bdbd5bd32924e92a48abb11d8d71c40f954783`. The test forced Bogota V6 payload and V5 fork-choice calls. Both end states matched the public debug API byte for byte.

| Beacon slots | Signed blocks | Payloads | New EL heights | EL head | Finalized EL |
| --- | ---: | ---: | ---: | ---: | ---: |
| 7,777–7,904 | 127 | 126 | 53 | 7,477 | 7,412 |
| 7,905–7,936 after restart | 31 | 31 | 31 | 7,508 | 7,444 |

The test rechecked 157 stored execution records covering 47,098 transactions after restarting the Engine. It compared hashes, parent links, state roots, slot numbers, gas and transaction counts. The first 73 records overlapped the starting execution database. Blocks were absent at slots 7,802 and 7,921. The block after slot 7,839 skipped its payload. This replay leaves a gap between the genesis prefix and slot 7,776. The selected terminal envelopes were tested explicitly. The replay does not establish independent peer consensus.

The first attempt left the finalized execution marker at 7,412 after the second leg. The new finalized consensus checkpoint was at slot 7,872, before the restart. With `--archive-dir`, the importer now locates the older block using the state's retained block roots and rehashes its message before using the payload bid's parent. A fresh two-leg run and a restart both confirmed finalized execution block 7,444. If the required history is unavailable, the client still cannot infer the mapping from a single checkpoint.

To reproduce the test, supply a closed, checkpointed `chain.sqlite` from eth-cpp at Orb height 7,424. The test copies it into a temporary directory and writes only to that copy. Allow about 6 GiB of free disk space. The first run downloads the public inputs if the service retains historical states. Add `--offline` to reuse a complete cache.

```sh
python3 -B tests/orbit_recent.py build/beacon ../eth-c++/build/eth-cpp \
  "$SNAPSHOT/chain.sqlite" --cache build/orb-recent
```

### Live paired follow from 7936 through 8288

Starting with the checked 7936 state and the isolated eth-cpp database, the authenticated follower processed 347 more signed blocks. The [eleven successive checkpoints](results/orb-finalized-8288.jsonl) all matched the public Beacon API's SSZ byte for byte. At slot 8288, execution head was 7852, safe and finalized were both 7789, and payload 7853 still awaited selection. Each JSON line records the source slot, the verified block and state roots, the SSZ digest and size, the archived file counts for that interval and the execution labels observed immediately after publication. The source supplies consensus finality.

The original numeric follower stopped at [the competing signed sibling](ORB-SIBLINGS.md) without replacing the 8096 checkpoint. The patched C++ follower resumed there with `--by-root`. It excluded slot 8115. The selected branch also had no blocks at 8131, 8148, 8190 or 8226.

Both [local peer modes](RANGE-SYNC.md) replayed the same eleven archives without another Engine import. They each checked 347 blocks and 346 envelopes and produced the exact 8288 state. The by-head run used 45 streams and the by-range run used 46. The archives contain 348 envelope files across the individual ranges. A restart checked the 8096 anchor a second time. The envelope at 8032 was valid at the end of one range, but the child at 8033 skipped that bid. The full replay requested neither a duplicate nor that skipped envelope. It included the 7936 anchor and the terminal envelope at 8288.

### Checking Orb columns from slot 8384 through 8415

The [fixture builder](../tests/range_column_capture.py) starts from the saved post-block state at 8384. Its SHA-256 must be `2b9c652c71260bbf00af19350603297cccda2ffe03e05609d25e769ef7f257cc`. The downloader follows parent roots from the pinned 8415 block, then requests signed envelopes and sidecars by root. It uses the public Orb endpoint only when given `--download` and a new fixture directory. The C++ follower then verifies the captured branch through a loopback HTTP server.

```sh
make -j4 build/beacon build/range-sync build/backfill build/libp2p-peer
config=../eth-cl-refs/orb-devnet-1/cl/config.yaml
state=STATE_8384.ssz
fixture=build/orb-8415
python3 -B tests/range_column_capture.py --state "$state" --config "$config" \
  --fixture "$fixture" --download
python3 -B tests/range_column_capture.py --state "$state" --config "$config" \
  --fixture "$fixture"
```

The Mac downloaded all 87 objects. Offline verification passed on macOS ARM64 and Linux x86-64. Both hosts reproduced the SSZ digest `57f52c957c52640f405295e82a681a70fbd6519af410c22d7d32e569b1fc973b` of the independently checked slot-8415 state.

| Captured data | Count |
| --- | ---: |
| Signed child blocks, with missed slots 8397 and 8402 | 29 |
| Signed envelopes, including the 8384 anchor | 30 |
| Bids with blob commitments | 28 |
| Commitments | 217 |
| Sidecars, indices 0 through 63 | 1,792 |
| Cells and corresponding proofs | 13,888 |
| Uncompressed SSZ sidecar list bytes | 29,216,768 |

The [paired replay](../tests/range_column_engine.py) needs the same Bogota-capable eth-cpp build used above, the [Orb execution genesis](https://github.com/ethpandaops/ethereum-devnets/blob/e6e9b85df258ad1d7903bd76199bbf8cf2eba274/networks/orb/devnet-1/config/network-config/genesis.json) and a separate, closed execution database. To recreate that seed, put the public execution blocks through height 7946 in a local eth-cpp block cache. Run the following commands in the same shell as the capture. The test works on a temporary copy of the seed for each transport.

```sh
el=../eth-c++/build/eth-cpp
genesis=ORBIT_GENESIS.json
mkdir -p build/orb-seed
"$el" sync --genesis "$genesis" --cache ORB_BLOCK_CACHE \
  --db build/orb-seed/chain.sqlite --jobs 5 --height 7946 \
  --hash 0x880627d9443fc8ad7d3f9cb63e30505f19571b23ef2d27e7ec0fe4f3fb12b10a
python3 -B tests/range_column_engine.py --execution "$el" --genesis "$genesis" \
  --seed build/orb-seed/chain.sqlite --config "$config" --state "$state" --fixture "$fixture"
```

Add `--transport providers-head` for descending sync or `--transport providers-forward` for forward sync to test three types of failure together. In each run a local relay rejects the first block request and omits the primary's envelope response by root. Alternate sockets retrieve the missing blocks and envelopes through the same libp2p bridge. A separate C++ column responder supplies the odd indices for the first and last bids. These are controlled local providers serving the same signed public history.

Both directions stopped before submitting the last payload when a terminal column was absent. The complete retries verified 1,792 sidecars and reached the exact checkpoint and execution head shown below. Each mode exercised one block fallback, one envelope fallback and two column fallbacks. After the Engine restart, every canonical execution block hash from height 7,946 through 7,975 matched the signed payload chain.

The two transports are a local Beacon API and a [loopback libp2p bridge](RANGE-CLI.md#independent-libp2p-transport-check). The HTTP replay runs with four envelope and four column requests allowed in flight. Each run withholds the final column list first and then retries with the complete set. The test checks the execution call order, the saved checkpoint, every archived sidecar and every canonical execution block after restarting eth-cpp. The first run exercises a late failure when earlier payloads may already be stored by the Engine. Neither transport exercises discovery or network-wide sampling.

On the Mac, the isolated eth-cpp seed executed 7,946 blocks and 2,405,129 transactions from genesis. The two C++ receivers produced the same result with that seed in the release build and under AddressSanitizer and UndefinedBehaviorSanitizer. The execution binary was unchanged across runs.

| Observation per transport | Missing sidecars at 8415 | Complete retry |
| --- | ---: | ---: |
| `engine_newPayloadV6` submissions | 29 | 30 |
| `engine_forkchoiceUpdatedV5` calls | 0 | 1 |
| Canonical execution head | 7,946 | 7,975 |
| Published ranges | 0 | 1 |
| Saved beacon state slot | 8,384 | 8,415 |

Both retries saved byte-identical sorted column lists. The peer replay negotiated 33 streams, including 28 column requests. After each restart the test matched all 30 canonical hashes at heights 7946 through 7975 against the signed envelopes and the known seed. The checked payload at height 7976 still needed a child to select it. This test makes no assertion about a newer finalized execution label because the short archive lacks the older checkpoint block.

For a two-peer retry, append `--transport fallback` to the paired command. The primary serves the even indices at slots 8384 and 8415 over the loopback bridge. A second C++ responder on a Unix socket receives only the missing odd indices. With one terminal index withheld across both peers, eth-cpp received 29 payloads and no fork choice update. The checkpoint stayed at 8384 and no archive was published. The complete retry used 35 exchanges, including 30 column requests and two fallbacks. It verified all 1,792 sidecars and reproduced the same execution hashes after restart. Both the release and sanitized C++ clients passed on the Mac.

The paired test also reuses the successful libp2p connection and the verified 8415 state for [historical backfill](BACKFILL.md#fetch-a-historical-branch). The responder has 29 signed blocks and an unsigned checkpoint at 8384. Asking for 29 parent links must fail without a partial result. Asking for 28 verifies every selected envelope down to 8385 across the two missed slots. The test expects no additional Engine calls.

### Public checkpoint comparison from 8960 through 8992

On December 30 Singapore time, the C++ follower downloaded 30 signed blocks and 31 envelopes from the public Orb Beacon API. It verified 1,856 sidecars from 29 bids using four concurrent envelope requests and up to four column requests. The resulting state matched the separate C++ and eth-cpp observer byte for byte at finalized slot 8992. Its SHA-256 was `7eddf32d0722d8375268481b2822d8b0b6022cb623e4e677a5b75c0fb964353a`.

The C++ archive responder then served this range through the loopback libp2p bridge. The descending range requester reconstructed the same state and all 91 archive files in 34 exchanges. Starting from the 8992 root, backfill independently verified 29 historical envelope signatures down to 8962 in two requests. The download and peer replays used consensus and column checks. Only the separate observer executed the transactions.

### Continuous checkpoint replay

The [checkpoint table](results/orb-8320-10656.jsonl) records 74 Orb checkpoints from slot 8,320 through 10,656. The public source supplied the finalized block roots. At capture time the C++ follower imported signed data with a local eth-cpp. We compared the SSZ bytes at each checkpoint with a separate public Beacon API download. The table pins the consensus block root, state root, SHA-256 of each serialized state and the execution height and hash reported as latest by eth-cpp. After the first row it also gives the block and envelope counts since the preceding checkpoint.

The [offline regression](../tests/orb_checkpoints.py) needs just one of these starting states, the matching Orb configuration and the corresponding [published archive ranges](ARCHIVE.md#published-layout). Retain the original checkpoint boundaries, including the ranges that end before a missed slot. Each invocation extends the client's own previous output. The test checks every resulting state against the public digest and, with `--rattle`, compares both clients' SSZ bytes directly. It also checks C++ block and state roots and the reported envelope counts.

```sh
python3 -B tests/orb_checkpoints.py build/beacon \
  --config "$config" --state "$states/state-8320.ssz" --archive "$archive" \
  --rattle "$RATTLE" --threads 1
```

Use `--through 8415` to stop at an earlier checkpoint. Starting from slot 8,320, the C++ client and eth-cl-rattle at `32df904` reproduced all 73 subsequent states byte for byte. The history spans 2,288 signed blocks and 48 missed slots. Per-range replay checks 2,284 envelopes. The C++ trace checks the selected heights, parent hashes and checkpoint execution labels.

Add `--uninterrupted` for one invocation per client without intermediate restarts. This mode checks every recorded C++ checkpoint root and compares the final SSZ. It checks **2,283 envelopes**. The signed children skipped bids at slots 9,386, 9,696, 10,247, 10,338 and 10,467. In particular, the range ending at 9,696 verifies a valid terminal envelope. Block 9,697 extends its parent at execution height 9,228 instead. The execution chain ends with a verified terminal envelope at height 10,167. The captured Engine head at slot 10,656 was its parent at 10,166.

The test checks signed consensus transitions offline. It does not send payloads to an Engine, check data availability or measure throughput. The repository includes the public checkpoint digests. The large state and archive files must be supplied separately.

### Orb replay through slot 12064

The [continuation table](results/orb-after-10656.jsonl) adds ten epoch checkpoints through 10,976 and a later public finalized checkpoint at 12,064. For the last range, the C++ follower started with a copy of the verified execution database and the signed chain's post-state at 10,976. It checked the pending anchor envelope, fetched signed ancestry by root with five block readers and three envelope readers, and used eth-cpp with Bogota enabled from time zero. It checked 1,070 blocks and 1,063 envelopes across 1,088 slots. The restored Engine returned the same execution head hash after restart. Latest, safe and finalized execution heights were 11,546, 11,482 and 11,482. The terminal pending bid was at 11,547.

The resulting state matched the public SSZ byte for byte. The 513-second live run includes network waits and execution validation. The follower trusted the public finalized header. It did not check data columns in this run or participate in live fork choice.

```sh
python3 -B tests/orb_checkpoints.py build/beacon \
  --config "$config" --state "$states/state-10656.ssz" --through 12064 \
  --archive "$archive" --archive "$continuation" --rattle "$RATTLE" --threads 2
```

Supply each archive once. If all the ranges share one archive, use a single `--archive` flag. The C++ and pinned Rattle clients matched all eleven new checkpoints across 1,389 signed blocks and 19 missed slots. Both also matched in one pass with `--uninterrupted`. The offline checks count 1,380 envelopes across those ranges. The last range contributes 1,062 because the offline replay starts after the anchor block. The live follower also checked the pending anchor envelope.

The C++ [validator history check](ORB-VALIDATOR.md#audit-a-validator-across-epochs) independently replayed the two intervals from 8,320 to 10,976 and 10,976 to 12,064 using the same public anchors and tips. It verified four assignments for index 45221 at 8,915, 9,909, 10,510 and 10,850. None appeared in their complete eligible windows. No other duties were assigned to this index in epochs 260 through 377. These historical observations say nothing about later duties.

### Paired replay with data availability after slot 12,064

On December 30, 2026 the Linux C++ pair started from the checked state and execution database at 12,064. One 224-slot advance timed out waiting for the final Engine update after payload 11,768. The consensus client published no checkpoint. A timeout leaves the Engine outcome uncertain. We set that database aside and repeated the interval from a fresh copy of the original seed. The first run covered 96 slots and each subsequent run covered 64.

Each run used the [public Orb Beacon API](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/12288), `--by-root`, `--finalized-slot`, `--retry-envelopes`, `--require-columns` and `--recover-columns`. The client required 64 verified columns for each selected blob-bearing payload and shared one archive across restarts. The Engine ran with Bogotá active from time zero. Each run checked the block and state roots against a fresh canonical, finalized header. After each restart, eth-cpp returned the same latest, safe and finalized heights and hashes it reported before shutdown.

| End slot | Blocks | Envelopes | Verified columns | Cell proofs | EL latest | EL safe and finalized |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 12,160 | 94 | 95 | 5,824 | 42,496 | 11,640 | 11,576 |
| 12,224 | 64 | 65 | 3,840 | 28,544 | 11,704 | 11,640 |
| 12,288 | 63 | 64 | 4,032 | 28,800 | 11,767 | 11,704 |
| 12,352 | 64 | 65 | 3,776 | 29,056 | 11,831 | 11,767 |
| 12,416 | 61 | 62 | 3,520 | 27,456 | 11,892 | 11,831 |
| 12,480 | 62 | 63 | 3,840 | 28,416 | 11,954 | 11,892 |
| 12,544 | 64 | 65 | 3,840 | 28,224 | 12,018 | 11,954 |
| 12,608 | 64 | 65 | 3,904 | 28,416 | 12,082 | 12,018 |
| 12,672 | 64 | 65 | 3,904 | 28,480 | 12,146 | 12,082 |
| 12,736 | 62 | 63 | 3,776 | 28,480 | 12,208 | 12,146 |
| 12,800 | 63 | 64 | 3,712 | 28,288 | 12,271 | 12,208 |
| 12,864 | 64 | 65 | 4,032 | 28,864 | 12,335 | 12,271 |
| 12,928 | 64 | 65 | 3,776 | 27,904 | 12,399 | 12,335 |
| 12,992 | 60 | 61 | 3,712 | 28,160 | 12,459 | 12,399 |
| 13,056 | 63 | 64 | 3,840 | 28,160 | 12,522 | 12,459 |

The [checkpoint record](results/orb-12064-paired.jsonl) covers 976 signed blocks. It counts work per process, including rechecked anchor bids. The pair verified 991 envelopes, 59,328 column sidecars and 439,744 cell proofs. One envelope request succeeded on a second attempt after a 250 ms delay at slot 12,867. None of these segments required cell reconstruction.

An independent eth-cl-rattle v0.5.1 replay used the same archived blocks and envelopes, starting each range from its own preceding output. Its SSZ matched the C++ pair byte for byte at all 15 checkpoints. The public service returned HTTP 403 for the historical state at 12,160. The final state at [13,056](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/13056) also matched the separately downloaded public state byte for byte, with SHA-256 `f792b5c51c6a412e120e9e61065f8aa8d7f03c5195c0c771e42da94db1e46312`. Finality still depends on the public source.

### Continuing from 13,056 to the validator duty

For the next run we copied the closed SQLite database and its write-ahead log into an isolated directory on the same Linux VM. On startup the execution client had to return all three saved heights and hashes before the next consensus client could follow. Rattle started from the separately downloaded public state at 13,056. Both clients used the same archived signed blocks and envelopes. Each new process loaded the prior checked output of its own client.

| End slot | Blocks | Envelopes | Verified columns | Cell proofs | EL latest | EL safe and finalized |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 13,120 | 64 | 65 | 3,840 | 28,480 | 12,586 | 12,522 |
| 13,184 | 62 | 63 | 3,904 | 28,736 | 12,648 | 12,586 |
| 13,248 | 64 | 64 | 3,904 | 28,608 | 12,711 | 12,648 |
| 13,312 | 61 | 62 | 3,904 | 28,928 | 12,772 | 12,711 |
| 13,376 | 61 | 61 | 3,840 | 28,288 | 12,832 | 12,772 |
| 13,440 | 64 | 65 | 3,776 | 28,544 | 12,896 | 12,832 |
| 13,472 | 32 | 33 | 1,856 | 14,272 | 12,928 | 12,864 |

At slot 13,106 an envelope request succeeded on retry. At 13,440 the consensus state matched the SHA-256 of the snapshot taken by a separate GCP machine just before [validator 45221's duty](ORB-VALIDATOR.md#verify-validator-45221-at-slot-13441). That snapshot preceded the vote and did not depend on the subsequent signed blocks.

The last segment waited for the Beacon API to mark [13,472](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/13472) finalized. The C++ pair verified all 32 signed blocks in the segment. The execution payload for slot 13,441 was block 12,898. After restarting eth-cpp, latest was block 12,928 and safe and finalized were 12,864. The consensus state matched Rattle and the separate public SSZ download byte for byte. Its SHA-256 was `09e744df339789096d986a5b2304261159a6f6635c29c6f5244f82ff6d74adcf`.

### Restarting with the streaming checkpoint writer

The [new writer](RESULTS.md#streaming-mainnet-checkpoints) resumed the public
Orb chain from 13,472 with the same eth-cpp binary and a copy of the stopped
execution database. Each restart preserved the latest, safe and finalized
execution hashes and heights. Each signed range also matched an independent
Rattle replay starting from its own previous state.

| End slot | Blocks | Envelopes | Verified columns | Cell proofs | EL latest | EL safe and finalized |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 13,536 | 64 | 65 | 4,032 | 28,800 | 12,992 | 12,928 |
| 13,600 | 60 | 60 | 3,520 | 27,520 | 13,051 | 12,992 |
| 13,696 | 92 | 93 | 5,568 | 42,176 | 13,143 | 13,082 |
| 13,792 | 96 | 97 | 5,888 | 42,816 | 13,239 | 13,175 |
| 13,824 | 32 | 33 | 1,920 | 14,528 | 13,271 | 13,207 |

The source confirmed the canonical finalized headers for all five rows.
It returned HTTP 403 for the older states at 13,536 and 13,600. Slot 13,664
had a state but no canonical block. We resumed from 13,600 and verified the
96-slot range through [13,696](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/13696)
including four missed slots. The output matched both the public state at
13,696 and the separately downloaded finalized state, with SHA-256
`4059af94a5b686b385707058c6121a2fa4e451ca01ed5806299709c057ded635`.

The first attempt at 13,792 timed out after payload import, before the
client received a fork-choice confirmation. The client withheld the
checkpoint and archive range. We left the affected database aside and
started again from a fresh copy of the stopped 13,696 database with
[`--forkchoice-timeout-ms 300000`](ENGINE-CHECKPOINT.md#waiting-for-a-fork-choice-update).
Both new ranges passed the same checks, including eth-cpp restart and
comparison with the public SSZ states. This run did not measure how much
time the update itself needed. The state at
[13,824](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/13824)
also matched the separately downloaded finalized state with SHA-256
`a431f331f53720eb45bcfba311e1834b4fba90f5e5ae4e9cbd1ff158058a8055`.

### Eight more paired restarts through 14,432

Each restart checked eth-cpp's latest, safe and finalized execution hashes
and heights. The C++ follower checked the public canonical block header and
each signed range produced the same state bytes as a separate Rattle replay.

| End slot | Blocks | Envelopes | Verified columns | Cell proofs | EL latest | EL safe and finalized |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 13,920 | 93 | 94 | 5,632 | 42,112 | 13,364 | 13,302 |
| 13,952 | 31 | 32 | 1,792 | 13,696 | 13,395 | 13,333 |
| 14,048 | 93 | 93 | 5,568 | 42,304 | 13,487 | 13,425 |
| 14,112 | 63 | 64 | 3,648 | 27,008 | 13,550 | 13,487 |
| 14,208 | 94 | 94 | 5,760 | 41,920 | 13,643 | 13,580 |
| 14,304 | 93 | 94 | 5,504 | 41,344 | 13,736 | 13,675 |
| 14,400 | 94 | 94 | 5,696 | 42,880 | 13,829 | 13,768 |
| 14,432 | 32 | 33 | 1,792 | 13,888 | 13,861 | 13,797 |

An envelope at 13,874 needed a retry. The first run toward 14,208 stopped
on HTTP 500 after processing 14,134. It published no new checkpoint or
archive range. We preserved the stopped database, copied its data and
write-ahead log, and checked that the Engine still exposed the three
execution labels from 14,112 before replaying the range successfully.

The public API did not serve the first six historical states. The last two
matched separate SSZ downloads. The
[14,432 header](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/14432)
and the separate finalized-state download agreed with the C++ result.
The state file's SHA-256 was
`64a66d3662a7e5f35b40b215dfdbdf8f2b0831828d8b588e78feedb1ca17ea60`.

### Four more paired restarts through 14,784

| End slot | Blocks | Envelopes | Verified columns | Cell proofs | EL latest | EL safe and finalized |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 14,528 | 89 | 90 | 5,376 | 40,832 | 13,950 | 13,891 |
| 14,624 | 86 | 86 | 5,184 | 41,280 | 14,035 | 13,979 |
| 14,752 | 120 | 120 | 6,720 | 53,888 | 14,154 | 14,094 |
| 14,784 | 31 | 32 | 1,920 | 14,016 | 14,185 | 14,122 |

The C++ pair reopened the execution database and checked all three labels
at each stop. All four states matched the public canonical headers and
Rattle's SSZ output. Public states were available for the last two stops
and matched byte for byte. The last range also reproduced the voted
root at 14,773 and the signed block bytes at 14,774 and 14,775 from
[validator 45221's finalized inclusion](results/orb-included-14773.json).
The execution payload at 14,773 had height 14,175.

Across [39 restarts since 12,064](results/orb-12064-paired.jsonl), the C++ pair
checked 2,647 signed blocks, 2,678 envelopes, 159,872 column sidecars and
1,196,608 cell proofs. The observer and replay still use the public Beacon
API for chain selection.

### Native continuation from 14,784

The public peer advertised 80 custody groups. At slots 14,785, 14,786,
14,816 and 14,944 the Beacon API returned the same 39 columns in the
first half of the matrix and 41 in the second half. A request for 0–63
failed, as did one HTTP request for replacements. The client kept the
last verified checkpoint. The first 64 indices in the observed union
matched the selection derived from the signed node record.

The [next paired run](results/orb-14816-native.json) used that explicit
list. The native peer supplied 27 signed blocks, 28 payload envelopes
and all 1,536 sidecars through 14,816. The pair verified 12,736 cell
proofs. On restart eth-cpp reported latest 14,212 with safe and finalized
at 14,122. The execution hashes matched the public RPC. C++ and Rattle
replayed the archive and matched the saved state byte for byte.

For [14,816 → 14,822](results/orb-14822-native.json), the requester
derived the same 64 indices with `--column-indices custody`. Automatic
selection excluded the peer because its signed record retained an
obsolete zero `syncnets` byte on Izar. Passing its specific `--peer-id`
allowed the client to use the signed group count as a hint. The public
peer supplied all six blocks, seven envelopes and 448 sidecars. The pair
verified 3,200 cell proofs and reopened eth-cpp at 14,218. Both independent
replays matched. Both native ranges used public finalized headers for
chain selection. The node did not follow the unfinalized tip.

The [continuation through 14,848](results/orb-14848-native.json) used
the same explicit peer and a new finalized public target. The peer served
26 blocks, 27 envelopes and 1,728 sidecars. The pair checked 12,032 cell
proofs. After restart, eth-cpp reported latest 14,244 and kept safe and
finalized at 14,122. The public RPC agreed on all three hashes. The
consensus checkpoint matched the public header and both offline replays.

The [next 32 slots](results/orb-14880-native.json) included 25 signed
blocks and 26 envelopes counting the repeated anchor. The pair verified
1,600 sidecars and 13,312 cell proofs. After restart at slot 14,880,
eth-cpp reported latest 14,269 with safe and finalized still at 14,122.
All three hashes matched public execution RPC. The state matched the
public finalized header and both the C++ and Rattle replays.

On [14,880 → 14,912](results/orb-14912-native.json), the same peer
served 29 blocks, 30 envelopes and 1,920 sidecars. The pair verified
14,720 cell proofs. The restarted Engine reported latest 14,298 and
kept safe and finalized at 14,122. All three hashes matched public
execution RPC. The checkpoint matched the finalized public header and
both offline replays.

On [14,912 → 14,976](results/orb-14976-native.json), the pair
processed 55 blocks and 55 envelopes. The child skipped the bid at
14,974, so the execution head advanced by 54 blocks. The client verified
3,264 sidecars and 26,048 cell proofs. After restart, the latest height
was 14,352. Safe and finalized advanced to 14,298, matching the previous
checkpoint's execution head. All three hashes matched public execution
RPC. The public finalized header and both independent replays matched.

On [14,976 → 15,232](results/orb-15232-native.json) one peer served
248 signed blocks and 249 envelopes across 256 slots. All eight gaps
were missed slots. The client checked 14,912 sidecars and 111,552 cell
proofs. After restart, the Engine returned latest 14,600 with safe and
finalized at 14,538. All three labels matched public RPC. Both replay
clients reproduced the signed checkpoint. The archive test also checks
that the finalized execution hash occurs in the selected payload chain.

### Offline replay from 12,064 to 14,784

The [checkpoint test](../tests/orb_checkpoints.py) can repeat these 39
ranges from the original consensus state without running the Engine. Use
the archives from each capture, with one published range per end slot.

```sh
python3 -B tests/orb_checkpoints.py build/beacon \
  --config "$config" --state "$states/state-12064.ssz" --through 14784 \
  --archive "$first" --archive "$second" --archive "$third" --archive "$fourth" \
  --archive "$fifth" --archive "$sixth" --archive "$seventh" \
  --rattle "$rattle"
```

The default checks each output against the recorded SSZ digest and compares
both clients byte for byte. All 39 digests have an independent Rattle
comparison. Nine also have a separate public state download. With
`--uninterrupted`, each client processes the entire input in one invocation.
The test still checks every C++ checkpoint root and execution parent, then
compares the final states. The offline replay checks 2,639 envelopes. The
children skipped bids at 13,187, 13,373, 13,555, 13,962, 14,130, 14,342,
14,541 and 14,641.
The 39 extra envelopes in the paired run are the anchor bids checked when
resuming.

### Offline replay through 15,232

To include the native ranges, change `--through` to `15232` and add
one `--archive` argument for each of the seven additional archive directories.
These ranges end at 14,816, 14,822, 14,848, 14,880, 14,912, 14,976 and 15,232.
To check only the native ranges, start at the saved 14,784 state. Across
all 46 ranges from 12,064, both replay modes checked 3,063 blocks and
3,054 child envelopes on GCP. C++ and Rattle matched byte for byte at all 46
stops and after one uninterrupted run.

For the seven native archives the test also checks the anchor envelopes,
payload ancestry, exact 64-index selection, SSZ offsets, sidecar block
roots and counts of cells and proofs. The structural checks do not repeat
the online KZG verification or start an execution client.

## Independent replay

Build this repository and [eth-cpp at 330108f](https://github.com/jiayaoqijia/eth-cpp/tree/330108f8ceb96b09094b6ac0c923bea8e18b43d9). The second argument is the execution repo containing `build/eth-cpp` and `tools/orbit.py`.

```sh
python3 tests/orbit.py build/beacon ../eth-c++ --jobs 6
python3 tests/orbit.py build/beacon ../eth-c++ --jobs 6 --offline
```

The [runner](../tests/orbit.py) uses `build/orb-devnet-1` by default. Both commands accept `--cache DIR`. The online run requires a finalized, canonical, non-optimistic [slot 192 header](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/192). It downloads missing inputs, verifies the [config](https://config.orb-devnet-1.ethpandaops.io/cl/config.yaml) and [genesis state](https://config.orb-devnet-1.ethpandaops.io/cl/genesis.ssz) by SHA-256, and checks the [execution RPC](https://rpc.orb-devnet-1.ethpandaops.io/) identity and finalized height. Offline runs use the pinned commitments and cached inputs. A retired public devnet may require an existing cache.

## What matched

| Check | Result |
| --- | --- |
| Network | Chain ID 708091751, 45,216 validators, Izar and Bogota from genesis |
| Beacon chain | 177 signed blocks, 15 skipped slots, 176 signed execution envelopes |
| Beacon state at slot 192 | Finalized epoch 4, identical bytes on macOS ARM64, Linux x86-64 and the [Rattle reference](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05) |
| Execution | Genesis and heights 1–176, 18,281 transactions, 3,204,626,788 gas |
| Transaction types | 17,055 dynamic-fee and 1,226 blob transactions, no withdrawals |
| Per-payload checks | Slot, height, block hash, parent hash, execution state root, transaction count and gas used |
| Restart | Reloading the checkpoint at slot 96 yielded the same slot-192 bytes |
| Rejection checks | Damaged block signature, envelope signature, RANDAO reveal and signed message offset all failed and preserved the prior checkpoint |

Slot 133 had a block but no included payload. The next beacon block at slot 134 referenced the slot-133 beacon block and the execution payload from slot 130. The verifier used the child bid to resolve this before advancing. A missing required envelope fails the run.

| Commitment | Value |
| --- | --- |
| Genesis beacon state | `0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8` |
| Slot 192 block | `0x654a056134943ff08e0db93963264821bba8a360a024a047e9c9683e29856fc8` |
| Slot 192 state | `0x560a723151d0abe59e2b644c7d69a1807dbb1e49a186062fed63773e4b24615e` |
| SHA-256 of the slot-192 SSZ file | `d61035ebcd2e680825d88af9786d353a1d3286b5b44e468917d510749590739e` |
| Execution height 176 | `0x79fe1508d74ab1f45c0c2d043fa2f853633bf2743815cd95ab8aa38ad6e8dde7` |
| SHA-256 of concatenated binary execution hashes 0–176 | `32dfb6fc1acfca35d683dd2452e5d527bef11d4f8ca734b054d4552de92ef96c` |

## Separate checks

`python3 tests/engine_peer.py build/beacon ../eth-c++` starts a disposable execution server on its bundled chain 31337. The consensus client authenticated, received `engine_newPayloadV1` through `V5` in the capability list, and received HTTP 401 when given a wrong key. This check sends no Orbit payloads.

The [timing samples](results/orbit-arm.jsonl) compare the C++ and Rattle consensus programs on one Apple M3 Pro. Five alternating pairs with six threads took median times of 0.748 and 1.390 seconds respectively. All ten output hashes agreed. These timings include reading the capture, checking blocks and envelopes, and saving the state. Network download and execution replay were outside the measurement. The result applies to this capture and hardware. [Other chains](RESULTS.md) showed different performance.
