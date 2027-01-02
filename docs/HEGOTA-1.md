# Hegotá devnet 1

The C++ consensus client and eth-cpp processed public Hegotá devnet 1
from genesis through slot **2,624**, including the switch from Gloas to
Heze and from Amsterdam to Bogotá at slot 640. Across [19 execution
restarts](results/hegota-1-paired.jsonl), the pair checked 2,624 blocks,
2,642 envelopes, 167,296 columns and 1,296,128 cell proofs. Native libp2p
supplied all three types of data for the last 1,824 slots. A separate
consensus test at 7,456–7,488 had no execution client attached.

| Slots | Block and envelope source | Finality source | Blocks | Envelopes | Verified columns | EL latest after restart |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| [0 → 672](results/hegota-1-paired.jsonl) | Beacon API | Public finalized headers | 672 | 681 | 42,880 | 671 |
| [672 → 704](results/hegota-1-704-native.json) | Native libp2p | Pinned public finalized header | 32 | 33 | 2,112 | 703 |
| 704 → 800 | Beacon API | Public finalized header | 96 | 97 | 6,080 | 799 |
| [800 → 832](results/hegota-1-832-native.json) | Native libp2p | Pinned public finalized header | 32 | 33 | 2,112 | 831 |
| [832 → 1,088](results/hegota-1-1088-native.json) | Native libp2p | Pinned public finalized header | 256 | 257 | 16,256 | 1,087 |
| [1,088 → 1,344](results/hegota-1-1344-native.json) | Native libp2p | Pinned public finalized header | 256 | 257 | 16,384 | 1,343 |
| [1,344 → 1,600](results/hegota-1-1600-native.json) | Native libp2p | Pinned public finalized header | 256 | 257 | 16,384 | 1,599 |
| [1,600 → 1,856](results/hegota-1-1856-native.json) | Native libp2p | Pinned public finalized header | 256 | 257 | 16,192 | 1,855 |
| [1,856 → 2,112](results/hegota-1-2112-native.json) | Native libp2p | Pinned public finalized header | 256 | 257 | 16,384 | 2,111 |
| [2,112 → 2,624](results/hegota-1-2624-native.json) | Native libp2p | Pinned public finalized header | 512 | 513 | 32,512 | 2,623 |
| [7,456 → 7,488](results/hegota-1-7488-native.json) | Native libp2p | Signed finality update via HTTP | 32 | 33 | 2,048 | Unchecked |

The tests used chain 702633016 and the [public network configuration](https://github.com/ethpandaops/ethereum-devnets/tree/4d5921e0eba8378b0de957a87b760f318d22498c/networks/hegota/devnet-1/config/network-config).
Both genesis files and the consensus configuration matched the pinned
files byte for byte. The standard Heze schema applies. The legacy
`--hegota-devnet-0` mode is for a different network.

## January 1 public checks

### Advancing execution and verifying the saved columns

From checkpoint 21,491 the C++ clients followed the public finalized
[header at 21,600](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/21600)
on a copy of a closed eth-cpp database. They checked 108 signed blocks,
109 envelopes, 6,912 columns and 55,168 cell proofs. Execution repeated
height 21,418 and advanced through 21,526. The last bid lacked a child.
Latest stayed at 21,525 across restart, with safe and finalized at 21,462.
The output matched the public state byte for byte.

Starting from that checkpoint, the client followed the public finalized
[header at 21,728](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/21728).
The next 128 signed blocks required 129 envelopes, including the
previous tip. The clients verified 8,192 columns and 67,392 cell proofs
and executed 128 new payloads containing 15,097 transactions. After
restart the latest execution block was 21,653 and both safe and finalized
were 21,589. The terminal execution at 21,654 still needed a child.
Offline replay reproduced the public SSZ state exactly.

A [later paired run](results/hegota-1-22176-paired.json) started at
22,048 and followed the [finalized header at 22,176](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/22176).
The sampled head was 22,264. The consensus client checked 127 signed
blocks, 128 envelopes, 8,064 columns and 67,520 cell proofs. Eth-cpp
repeated height 21,972 and executed 127 new payloads through 22,099.
Those new payloads included 15,098 transactions. After restart the
latest canonical height was 22,098 and safe and finalized were 22,035.
These labels matched public RPC. Offline archive replay matched the
public SSZ state byte for byte (SHA-256
`1d5164c251cd4aa23c7608da2e25bc934bbb627e3e27285bfaa3d392de3d051d`).

A [longer replay](results/hegota-1-22336-paired.json) from the same
checkpoint reached [finalized slot 22,336](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/22336)
with a sampled head of 22,417. Of 287 executions, 128 repeated the prior
run. The 159 new payloads at heights 22,100–22,258 contained 18,866
transactions and consumed 2,824,174,771 gas. The additional consensus
checks covered 159 signed blocks, 10,176 columns and 80,576 cell proofs.
After restart latest was 22,257 and safe and finalized were 22,194,
matching public RPC. Offline replay and the public state matched SHA-256
`0697ce26de5859a2e930b294c237584cbe5cfe490d028d3ef93b93428c69bf61`.

Starting from 22,336, a [paired replay](results/hegota-1-22496-paired.json)
reached [finalized slot 22,496](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/22496)
at sampled head 22,565. It checked 158 signed blocks, 159 envelopes,
10,112 columns and 83,136 cell proofs. Eth-cpp executed heights
22,258–22,416, repeating the first payload. The new payloads included
18,855 transactions using 2,824,942,567 gas. After restart latest was
22,415 and safe and finalized were 22,351, matching public RPC. Offline
replay and the public state matched SHA-256
`ee79a71370e77a6ded06d94f14a096959a872886bf3fff566cd08af394642230`.

Separately, a loopback trial imported the signed anchor envelope at
22,336 and received blocks and envelopes for 22,337 and 22,338 through
[GossipSub](LIBP2P.md#receive-execution-payload-envelopes). Direct and
routed peers on Yamux and Mplex matched file replay at all three slots.
Each trial verified 192 columns from disk and ran without an Engine.

A [follow-up from 22,336](results/hegota-1-22624-paired.json) reached
[finalized slot 22,624](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/22624)
at a sampled head of 22,719. Of 287 executions, 159 repeated the previous
range. The 128 new payloads contained 15,091 transactions and consumed
2,264,042,582 gas. The additional checks covered 128 signed blocks,
8,064 columns and 65,408 cell proofs. After restart latest was 22,543
and safe and finalized were 22,479, matching public RPC. The archived
and public states matched SHA-256
`2f37e4ae22a48c8311c158e2f7beb826bdc83b4f806de2f8692621fb3948c785`.

The paired checkpoint test checks canonical block hashes, parent hashes,
state roots, transaction counts and gas used before and after restart.
Its transaction digest hashes the ordered sequence of raw 32-byte
transaction hashes. A separate re-execution from 21,664 to 21,696
covered execution heights 21,590 through 21,622 and matched all 3,991
transactions in the same order after restart.

A separate run at 21,536–21,568 re-executed heights 21,463–21,495
on a copy of that database. Adding `--verify-archive` to the command
below repeated consensus checks offline with all 33 signed envelopes,
2,112 columns and 16,768 cell proofs. Both outputs matched SHA-256
`0795aa8968652be6d1eccd1dde064e4d8b6a64b69b9ae64ccb2fbd23c30b67ad`.
The offline pass made no Engine calls.

### Signed candidate head

The [candidate replay](results/hegota-1-22623-attested.json) started at
22,336 with archived public data through 22,624. Two authenticated
loopback peers served the data. The Yamux peer supplied a 512-participant
proof signed at 22,624. It finalized 22,528 and attested to 22,623.
The Mplex peer supplied blocks, envelopes and columns. The server used
`--archive-column-bytes 402653184` because this archive exceeds the
default 64 MiB. The run used 323 exchanges including 283 column requests.

With [`--attested-head`](RANGE-CLI.md#replay-a-signed-candidate-head),
the CL checked 285 blocks, 286 envelopes and 18,112 columns. Eth-cpp
executed all 286 payloads. The candidate SSZ matched the public state
at 22,623 byte for byte. This mode forbids Engine fork-choice updates.
After restart latest stayed at 22,257 and safe and finalized at 22,194.
The test covers replay to a signed tip. Live peer selection and tracking
the canonical head remain separate work.

#### Two signed candidate rounds

Two [native loopback rounds](results/hegota-1-23103-rounds.txt)
used public archives ending at 22,944 and 23,104. Starting at 22,816,
the requester saved finalized 22,848 alongside candidate 22,943. It
then reopened 22,848, selected fresh peers, saved finalized 23,008
and reached candidate 23,103. All four files matched public SSZ. The
[paired run](results/hegota-1-23103-rounds.json) verified 8,000 and
16,128 columns respectively. Each proof had 512 participants.

The first round checked 128 envelopes and the second checked 256,
including a 96-envelope overlap. That gives 288 distinct envelopes.
Eth-cpp's valid-block counter increased by **352**, which initially
failed a check expecting 384 executions. The [64-entry cache](https://github.com/alt-research/eth-cpp/blob/d362f7f1c061a51560e2c6d395ee3b66190810f9/include/node.hpp#L344)
indexes [recent results by block height](https://github.com/alt-research/eth-cpp/blob/d362f7f1c061a51560e2c6d395ee3b66190810f9/src/node.cpp#L524-L543).
On this contiguous history that predicts 32 hits. A fresh run confirmed
the same 352 executions and all four states. Latest remained 22,735 and
safe and finalized remained 22,671 across the Engine restart. Neither
candidate changed canonical fork choice.

### Re-execution of a recent finalized epoch

The C++ pair replayed public slots **21,440 through 21,472** on GCP,
starting from the post-state at 21,440. The consensus client verified
32 signed blocks, 33 envelopes (including the outstanding anchor bid),
2,112 columns and 18,048 cell proofs. Its output matched the separately
downloaded [finalized checkpoint](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/21472)
byte for byte (SHA-256 `cd48a11f0537fff8027dd0bfddd816f1907cbc4b86bc4e6c5454db1da2e15975`).

The execution client started from a disposable copy of the
[eth-cpp snapshot at height 21,418](https://github.com/alt-research/eth-cpp/blob/37bcf81cc0de950932753762a91cf35a4c6706d5/docs/hegota-devnet-1-peer-21418.json).
Its `eth_cpp_valid_blocks_total` counter increased by 33. Each execution
block from 21,367 to 21,399 matched its canonical block hash, parent hash
and state root. The test sent no forkchoice updates. Latest, safe and
finalized stayed at 21,418, 21,366 and 21,334 across restart. This checks
an overlapping interval and leaves the continuous paired prefix at 2,624.

Use a closed, checkpointed `chain.sqlite` retaining states for the requested
range. The test makes a temporary copy, so allow space for a second database.
Omit `--end-slot` to select the latest public finalized header with a current
snapshot. All three execution options are required for paired verification.

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/public_devnet_checkpoint.py \
  build/beacon hegota-devnet-1 "$config" --setup "$setup" --end-slot 21472 \
  --execution "$eth_cpp" --execution-genesis "$genesis_json" \
  --execution-snapshot "$chain_sqlite"
```

### Resume from a paired checkpoint

To advance execution beyond the copied database, use `--resume-slot`.
Start at the finalized beacon slot that produced the snapshot. The first
selected envelope must extend its canonical execution head. A pending
bid at the anchor can be executed again. The test checks the parent of
every payload, counts actual executions, sends fork-choice updates only
to the disposable copy and repeats the consensus replay offline.

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/public_devnet_checkpoint.py \
  build/beacon hegota-devnet-1 "$config" --setup "$setup" --verify-archive \
  --resume-slot 22624 --end-slot 22816 --execution "$eth_cpp" --verify-public-el \
  --execution-genesis "$genesis_json" --execution-snapshot "$chain_sqlite"
```

With `--verify-public-el`, the test checks the public execution chain ID
and genesis block, then compares the hashes at the local latest, safe
and finalized heights before replay and after restart. It queries each
distinct height once so the public head can advance during the test.
This option needs an advancing paired replay. A public RPC failure
fails the check.

The [paired resume](results/hegota-1-22816-resume.json) started from
22,624 and reached [finalized slot 22,816](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/22816)
when the sampled head was 22,885. The C++ pair checked 192 blocks,
193 envelopes, 12,224 columns and 100,480 cell proofs. Eth-cpp executed
heights 22,544 through 22,736 including one overlap. The canonical
interval contained 22,663 transactions using 3,409,500,154 gas. Latest
advanced from 22,543 to 22,735 and safe and finalized from 22,479 to
22,671. Both sets of hashes matched public RPC by height. Restart
preserved the labels and transaction digest. Offline and public SSZ
matched SHA-256
`77e7ef72a059831c258b7c07d5937c53c674688e17509f12e6a5b6d39ff70cc8`.

An [HTTP resume to 22,944](results/hegota-1-22944-resume.json) checked
128 signed blocks, 129 envelopes, 8,064 columns and 66,304 cell proofs.
The observed head was 23,022. Eth-cpp executed heights 22,736–22,864.
After restart latest was 22,863 and safe and finalized were 22,799.
The labels matched public RPC and the archive reproduced the public SSZ.

In a [separate replay](results/hegota-1-22943-head.json) two native
loopback peers served the same archive from 22,816. A 512-participant
proof at 22,944 finalized 22,848 and attested to 22,943. Both files
from `--attested-head --finalized-out` matched the corresponding public
SSZ downloads. The requester verified 127 blocks and 8,000 columns.
Eth-cpp executed 128 payloads and kept its original canonical labels
through restart, as required for an unfinalized candidate.

The [HTTP replay from 22,944 to 23,104](results/hegota-1-23104-resume.json)
ran at sampled head 23,171 and verified 160 blocks, 161 envelopes,
10,176 columns and 84,544 cell proofs. Eth-cpp executed heights
22,864–23,024. After restart, latest was 23,023 and safe and finalized
were 22,959. Both heights matched public RPC. Replaying the archive
produced the same SSZ as the public endpoint.

The [next HTTP replay](results/hegota-1-23264-resume.json) advanced
from 23,104 to finalized slot 23,264 at sampled head 23,329. It checked
160 blocks, 10,240 columns and 82,752 cell proofs. Eth-cpp executed
161 payloads at heights 23,024–23,184. Public RPC confirmed the restarted
latest hash at 23,183 and safe and finalized hashes at 23,119. The archive
again reproduced the public beacon state byte for byte.

At head 23,471, the [resume through finalized slot 23,392](results/hegota-1-23392-resume.json)
checked 128 blocks, 8,192 columns and 66,048 cell proofs. Eth-cpp executed
129 envelopes at heights 23,184–23,312. Latest reached 23,311 and safe
and finalized reached 23,247. The public execution hashes matched after
restart and the offline replay reproduced the public state.

The [next 160 blocks](results/hegota-1-23552-resume.json) reached finalized
slot 23,552 at head 23,619. C++ checked 10,176 columns and 84,544 cell
proofs. Eth-cpp executed 161 envelopes at heights 23,312–23,472. After
restart, latest was 23,471 and safe and finalized were 23,407. Public
RPC confirmed both hashes and offline replay matched the public SSZ.

With the updated [signer cache](PERFORMANCE-COVERAGE.md#reusing-validated-signer-keys),
the [next resume](results/hegota-1-23584-resume.json) reached finalized
slot 23,584 at head 23,665. C++ verified 32 blocks, 2,112 columns and
17,344 cell proofs. Eth-cpp executed 33 payloads. The restarted latest
height was 23,503. Safe and finalized remained at 23,407. Those hashes
matched public RPC and the archived range reproduced the same state.

The [next resume through 23,680](results/hegota-1-23680-resume.json)
verified 96 blocks, 6,144 columns and 50,816 cell proofs at head
23,775. Eth-cpp executed 97 payloads at heights 23,504–23,600. Latest
reached 23,599 and safe and finalized reached 23,535 after restart.
Public execution hashes and offline beacon state bytes matched.

The [resume from 23,680 to 23,840](results/hegota-1-23840-resume.json)
sampled head 23,925. Eth-cpp executed 161 payloads at heights
23,600–23,760 for 160 signed blocks. After restart latest was 23,759
and safe and finalized were 23,695. Public hashes matched. The archive
reproduced the state after checking 10,240 columns and 84,160 cell proofs.

The [next HTTP replay through 24,000](results/hegota-1-24000-resume.json)
sampled head 24,072. It verified 160 signed blocks, 10,176 columns and
84,480 cell proofs. Eth-cpp executed 161 payloads at heights 23,760–23,920.
After restart latest reached 23,919 and safe and finalized reached 23,855.
The public execution hashes and offline replay state bytes matched.

The [HTTP resume from 24,000 through 24,160](results/hegota-1-24160-resume.json)
sampled head 24,238. C++ verified 160 signed blocks, 10,240 columns and
83,456 cell proofs. Eth-cpp executed 161 payloads at heights 23,920–24,080.
After restart latest was 24,079 and safe and finalized were 24,015.
Public execution hashes and offline replay state bytes matched.

### When the debug sidecar API is unavailable

The next resume from 24,160 stopped on HTTP 500 from the public Teku
debug sidecar route. The unfiltered blob route also rejected the eight
blobs in the first bid because its response limit was six. No failed
database became a new anchor.

To use the [filtered blob route](COLUMN-SYNC.md#derive-all-selected-columns-from-blobs),
pass `--columns-from-blobs` to `tests/public_devnet_checkpoint.py` with
the trusted setup. At 24,162 the signed bid had 12 commitments but only
10 distinct values. The first implementation expected 12 blobs and
rejected the short response. The client now requests the ten distinct
blobs and restores the original order. All 64 archived columns contained
identical cells and proofs at zero-based positions 6, 10 and 11.

The [retry through 24,384](results/hegota-1-24384-resume.json) started
from 24,160 at sampled head 24,453. C++ verified 224 signed blocks.
Across 222 payloads with blobs, 403 filtered requests returned 1,779
blobs covering 1,811 commitment positions. The client derived 14,208
columns locally and checked 115,904 cell proofs. Eth-cpp executed 225
payloads at heights 24,080–24,304. Restart preserved latest 24,303 and
safe and finalized 24,239. The 26,380 canonical transactions matched
after restart. Public execution hashes and offline replay SSZ matched.

The [next HTTP replay](results/hegota-1-24448-resume.json) resumed
at 24,384 and reached finalized slot 24,448 at sampled head 24,542.
C++ checked 64 signed blocks and fetched the next blob batch while
extending the current batch. The 120 requests returned 533 blobs for
536 commitment positions. Three payloads contained repeated blobs.
Reassembling the systematic cells from the 4,160 archived columns
confirmed these counts independently. The client checked 34,304
cell proofs. Eth-cpp executed 65 payloads at heights 24,304–24,368.
Restart preserved latest 24,367, safe and finalized 24,303 and all
7,541 canonical transactions. The public execution hashes and offline
replay SSZ matched.

The [following restart](results/hegota-1-24608-resume.json) reached
finalized slot 24,608 at sampled head 24,685. C++ verified 160 signed
blocks, 161 envelopes and 81,344 cell proofs across 10,304 columns
derived from 1,251 blobs. Eth-cpp executed payloads 24,368–24,528.
After restart, latest was 24,527 and safe and finalized were 24,463.
All five public execution hash checks passed. Offline replay reproduced
the state SSZ exactly.

The [next HTTP run](results/hegota-1-24736-resume.json) resumed at
24,608 and reached finalized slot 24,736 at sampled head 24,830.
The client verified 128 signed blocks and 129 envelopes, derived
8,192 columns from 1,054 blobs and checked 68,288 cell proofs.
Eth-cpp executed payloads 24,528–24,656. Restart preserved latest
24,655 and safe and finalized 24,591. Public execution hashes matched
at all five sampled heights. The archive reproduced the same state SSZ.

The [following HTTP run](results/hegota-1-24896-resume.json) reached
finalized slot 24,896 at sampled head 24,982. It verified 160 signed
blocks and 161 envelopes, derived 10,112 columns from 1,289 blobs and
checked 83,008 cell proofs. Eth-cpp executed heights 24,656–24,816.
After restart, latest was 24,815 and safe and finalized were 24,751.
All five public execution hashes and the offline replay state matched.

The [next HTTP restart](results/hegota-1-25056-resume.json) reached
finalized slot 25,056 at sampled head 25,209. The first attempt hit
the 600-second timeout before publishing a checkpoint. A fresh copy of
the closed database completed within the revised 1,280-second limit.
The CL verified 160 signed blocks and 161 envelopes, derived 10,240
columns from 1,316 blobs and checked 85,312 cell proofs. Eth-cpp
executed heights 24,816–24,976. Restart preserved latest 24,975 and
safe and finalized 24,911. Offline replay reproduced the state bytes
and all five public execution hashes matched.

From there the [HTTP follower](results/hegota-1-25216-resume.json)
reached finalized slot 25,216 at sampled head 25,288. It checked 160
signed blocks and 161 envelopes, derived 10,304 columns from 1,246 blobs
and checked 80,448 cell proofs. Eth-cpp executed heights 24,976–25,136.
Latest reopened at 25,135 and safe and finalized at 25,071. Five public
execution hashes matched. The offline replay reproduced the public state.

The [following restart](results/hegota-1-25280-resume.json) used the
denser validator index. It reached finalized slot 25,280 at sampled
head 25,359. It verified 64 signed blocks, 65 envelopes and 33,920 cell
proofs across 4,160 columns derived from 518 blobs. Eth-cpp executed
heights 25,136–25,200. The reopened database reported latest 25,199,
safe and finalized 25,135 and 7,552 canonical transactions in the
interval. The latest hash also matched the [safe hash from eth-cpp's
separate peer test](https://github.com/alt-research/eth-cpp/blob/bc7ec34448fb8503bddcabe9919074580493aaca/docs/hegota-devnet-1-peer-25236.json).
All four public execution hashes and the offline replay state matched.

The [next HTTP replay](results/hegota-1-25344-resume.json) reached
finalized slot 25,344 at sampled head 25,436. It checked 64 signed blocks
and 65 envelopes, derived 4,160 columns from 514 blobs and checked 33,152
cell proofs. Eth-cpp executed heights 25,200–25,264. On restart the latest
height was 25,263 and safe and finalized were 25,199. The interval held
7,518 canonical transactions. All four public execution hashes matched.
The offline replay produced the same state bytes.

With signer reuse enabled, the [following run](results/hegota-1-25408-resume.json)
reached finalized slot 25,408 at sampled head 25,480. It verified 64
blocks and 65 envelopes and checked 35,328 cell proofs across 4,160
columns derived from 547 blobs. Eth-cpp executed heights 25,264–25,328.
After restart latest was 25,327 and safe and finalized were 25,263.
The interval contained 7,594 canonical transactions. Four public
execution hashes and the replayed state bytes matched.

The [HTTP restart through 25,504](results/hegota-1-25504-resume.json)
sampled head 25,580 and verified 96 signed blocks and 97 envelopes.
It checked 49,664 cell proofs across 6,080 columns derived from 766
blobs. Eth-cpp executed 97 payloads. Latest reopened at 25,423 and
safe and finalized at 25,359. The interval held 11,317 canonical
transactions. Five public execution hashes and the offline replay
state bytes matched.

The [next HTTP restart](results/hegota-1-25568-resume.json) continued
to finalized slot 25,568 at sampled head 25,634. C++ checked 64 blocks,
65 envelopes and 31,936 cell proofs across 4,032 columns from 496 blobs.
Eth-cpp executed heights 25,424–25,488. Latest reopened at 25,487
and safe and finalized at 25,423. The interval contained 7,533 canonical
transactions. The offline state bytes and four public execution hashes
matched.

### Earlier checkpoint and restart checks

The public [finalized header at 21,024](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/21024)
was 64 slots behind head when sampled. From the canonical post-state at
20,992, the HTTP follower processed 30 signed blocks and 31 envelopes,
including the tip envelope. It checked 1,984 columns and 15,808 cell proofs.
The output matched the separately downloaded state byte for byte (SHA-256
`26accd766d669124c995ae7facb6698b1b0d1292909aa88ead76bd8ce49e67c9`).
Replaying the archived blocks and 30 parent envelopes also produced those
bytes. Neither run used an execution client.

The [public checkpoint test](../tests/public_devnet_checkpoint.py) then
replayed slots 21,025 through 21,056 on the combined build. It checked
32 blocks, 33 envelopes, 2,112 columns and 17,280 cell proofs and reproduced
the public state (SHA-256 `111ed8dc285a9ef918ced751ec0a09697aae6b77c2f731f2e7c35519df5c96d9`).
The test pins the config and genesis validators root. Each invocation
selects the current finalized header, so the range will change.

```sh
python3 -B tests/public_devnet_checkpoint.py build/beacon hegota-devnet-1 "$config" --setup "$setup"
```

Separately, the C++ pair resumed from the closed slot 2,624 database.
The native peer supplied an incomplete column response and the HTTP attempt
with column checks returned 500. A fresh HTTP replay with column checks
disabled processed 64 blocks and 65 envelopes through the
[slot 2,688 checkpoint](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/2688).
After an eth-cpp restart, latest was height 2,687 and both safe and finalized
were 2,623. All three hashes matched public execution RPC. This interval is
excluded from the column-verified totals above.

The next run used eth-cpp with `--devnet hegota-devnet-1` on a copy of
the closed slot 2,688 database. It replayed 64 blocks and 65 envelopes to
[slot 2,752](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/2752).
After restart the public execution hashes matched latest at height 2,751
and safe and finalized at 2,687. This run also omitted column checks.

The same CL binary separately replayed the public finalized range from
21,280 to [21,312](https://beacon.hegota-devnet-1.ethpandaops.io/eth/v1/beacon/headers/21312)
without an execution client. It verified 32 blocks, 33 envelopes, 2,112
columns and 16,640 cell proofs. The resulting bytes matched the public
checkpoint (SHA-256 `9d506514f299a62e671b570a20806daa6016467a83e8fc60238449834666ef06`).

## What the runs checked

The first ten ranges reached 32, 64, 160, 256, 352, 448, 544, 639,
640 and 672. Each restart reopened the execution database and checked
latest, safe and finalized. All 17 distinct nonempty execution labels
matched the public execution RPC by height and hash. The consensus
client checked 303,296 cell proofs. Restarting can recheck the preceding
slot's bid, so counts include repeated anchor envelopes. Independent
replay with eth-cl-rattle v0.5.1 produced identical state bytes.

The next run started from a closed copy of that database and the slot
672 state. A signed node identity from the public Beacon API supplied
the TCP peer. The C++ pair checked the range, updated fork choice and
reopened eth-cpp at height 703. The short range lacked the earlier
execution ancestry needed to advance safe and finalized, which stayed
at 607. All three labels matched the public execution RPC. The state
at 704 matched the public header and the independent replay.

After the pair reached 800 over HTTP, incomplete HTTP column responses
blocked the next range. A fresh copy of the slot 800 checkpoint used
the same public TCP peer for blocks, envelopes and all 33 column requests.
The client verified the required 64 sidecars per request before passing
the payload to eth-cpp. On restart, latest was 831 and safe and finalized
were both 735. All three matched the public execution RPC. The final state
root matched the pinned header and Rattle reproduced the SSZ bytes.

The same peer then supplied 256 more blocks and all 254 column lists
for the next range. The pair verified 128,256 cell proofs, advanced
latest to 1,087 and advanced safe and finalized to 1,023. After restart
all three execution hashes matched the public RPC. The C++ and Rattle
replays independently reproduced the state at 1,088.

Starting from a copy of that closed database, the pair verified 132,352
cell proofs on the way to 1,344. After another restart eth-cpp reported
latest 1,343 and safe and finalized 1,279. The public consensus header
and each execution hash matched. Both offline replays produced the
same state bytes as the paired run.

The next 256 blocks required another 133,568 cell proofs. The database
reopened with latest 1,599 and safe and finalized 1,535. The three hashes
matched public execution RPC. The state at 1,600 matched the finalized
public header and both independent replays.

From 1,600 through 1,856 the pair verified 16,192 columns and 130,752
cell proofs. The restarted Engine reported latest 1,855 with safe and
finalized at 1,791, all matching public execution RPC. Both clients
reproduced the checkpoint that matched the public finalized header.

From 1,856 through 2,112 the pair verified another 132,992 cell proofs.
The restarted Engine reported latest 2,111 with safe and finalized at
2,047. The three hashes matched public RPC, and the saved SSZ matched
the Rattle replay at each of the 18 stops.

The next connection served 512 signed blocks, 513 envelopes and 508 column
lists. The client verified 262,016 cell proofs. Reopening eth-cpp preserved
latest at 2,623 and safe and finalized at 2,559. The three block hashes
matched public RPC. C++ and Rattle reproduced the slot 2,624 state from
the previous checkpoint.

For the separate 7,488 result, all 512 sync committee members participated
at signature slot 7,553. The saved state matched the downloaded finalized
state. The runs ending at 704 and 7,488 used HTTP for columns. The
sessions ending at 704, 832 and 7,488 received 148, 209 and 209 remote
topic subscriptions respectively. These outbound range tests do not
establish continuous head tracking, gossip participation or validator duties.

## Repeat the paired test

Use a Linux test VM with [eth-cpp at 402eb9e7](https://github.com/jiayaoqijia/eth-cpp/tree/402eb9e7fc9deced841d52292d530030392eb672).
Set `config` to the pinned directory containing `config.yaml`,
`genesis.ssz` and `genesis.json`. Choose a new output directory.
The command starts a temporary loopback Engine. It does not need
validator keys or an existing execution database. The tested executable
used the experimental native Bogotá implementation.

```sh
ETHCPP_NATIVE_BOGOTA=1 python3 -B tests/hegota_pair.py build/beacon "$ETH_CPP" \
  --config "$config/config.yaml" --state "$config/genesis.ssz" \
  --genesis "$config/genesis.json" --setup .deps/c-kzg/src/trusted_setup.txt \
  --output "$output" --through 64
```

Choose another recorded boundary through 672 to extend the test.
The endpoint must still serve the historical data. With an existing
archive, this offline comparison checks state bytes and replay outputs
at each stop. It checks the column file inventory only. The online
paired test performs the KZG checks.

```sh
python3 -B tests/hegota_checkpoints.py build/beacon \
  --config "$config/config.yaml" --state "$config/genesis.ssz" \
  --archive "$output/archive" --through 64 --rattle "$RATTLE"
```
