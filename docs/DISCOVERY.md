# Outbound discovery v5.1

`beacon-peers` starts with up to eight explicitly supplied [signed Ethereum
node records](ENR.md) over UDP. Each query uses a fresh, in-memory discovery identity.
It neither reads validator material nor writes identity keys. A normal
file import or cache reload still runs offline.

## Query a seed

Supply a complete `enr:` string from an independently selected bootstrap
list. Use a separate cache for each network.

```sh
make -j4 build/beacon-peers
build/beacon-peers --cache build/peers-mainnet --discover "$SEED_ENR" \
  --distances 0,255,256 --timeout-ms 4000
build/beacon-peers --cache build/peers-mainnet --role consensus \
  --config ../eth-cl-refs/mainnet/metadata/config.yaml \
  --epoch "$EPOCH" --genesis-root "$GENESIS_VALIDATORS_ROOT"
```

The default distance is zero, which asks the responder for its own
record. Other distances are the bit length of the XOR of the responder
and neighbor discovery IDs in network byte order. Pass distinct values
from 0 through 256. A request with only nonzero distances may return
no neighbors. The client still imports the authenticated seed. The
default single round contacts only the explicit seeds.

The default timeout is 2,000 ms. The accepted range is 1 to 10,000 ms
for the whole exchange. The [UDP client](../src/discovery.cpp) prefers a
signed IPv4 UDP endpoint and otherwise uses IPv6. The address policy
excludes loopback, private and several special-use ranges and requires
UDP ports above 1024. For local tests `--allow-loopback` restricts the
exchange and returned ENRs to 127.0.0.1 or ::1. The option cannot be
combined with public seeds. Run HTTP identity imports separately.

## Refresh a cache without hand-picking seeds

With a previously populated cache, select up to three unused discovery
identities and query at most three rounds of neighbors.

```sh
build/beacon-peers --cache "$DIR" --discover-cache 3 \
  --discovery-log "$WORK/udp.log" --discovery-rounds 3 --distances 0,255,256
```

`--discover-cache` accepts 1 through 8. It requires a discovery log
and cannot be combined with file, Beacon API or explicit seed imports.
The first round follows node ID order. It skips conflicts, previously
logged or explicitly skipped IDs, records without an allowed UDP
address and duplicate destinations in the batch. An empty selection
fails before any network request. A single selected seed still uses
the batch report format. Later rounds use records announced during
this invocation. Keep the UDP log across refreshes.

### Keep signed custodians available for sync

When UDP and TCP attempts share an exclusion policy, discovery can
spend a candidate before sync gets to use it. In a [mainnet cache
sample](results/mainnet-16002592-contacts.json), 26 of 345 discovery
contacts were TCP custodians in the resulting directory. Only 25
unreserved TCP custodians remained. These are signed advertisements.
The count does not establish that an endpoint would accept a connection.

In [two subsequent windows](results/mainnet-16002592-preserved.json),
7 of 72 UDP contacts before enabling the filter and 0 of 72 afterwards
were TCP custodians in the same final directory. Replies came from 62
and 63 contacts respectively. The windows used different peers, so the
reply counts alone cannot establish an improvement in reachability.

For a Fulu or later network, add `--preserve-custody` with
`--discover-cache` and `--role custody`. For example, use a single
attempt log with nonoverlapping discovery and sync invocations.

```sh
build/beacon-peers --cache "$DIR" --discover-cache 5 \
  --discovery-log "$WORK/attempts" --discovery-rounds 3 --distances 0,255,256 \
  --config "$CONFIG" --epoch "$EPOCH" --genesis-root "$GENESIS_VALIDATORS_ROOT" \
  --role custody --preserve-custody --limit 1
```

Both the initial scan and every relay scan leave matching TCP
custodians untouched. The client still imports their signed records.
If no eligible seed remains, discovery fails before sending a packet.
The output limit affects only the printed selection. The full cache
remains available for [range sync](RANGE-CLI.md#select-peers-from-a-signed-directory).
The [geth loopback regression](../tests/discovery_multipart.py)
checks both newly relayed and previously cached custodians.

## Query independent seeds

Repeat `--discover` once per seed. For example, to refresh a directory
before a [native range request](RANGE-CLI.md#select-peers-from-a-signed-directory), run

```sh
build/beacon-peers --cache "$DIR" --discover "$SEED_A" --discover "$SEED_B" \
  --distances 0,255,256 --timeout-ms 3000 --role consensus \
  --config "$CONFIG" --epoch "$EPOCH" --genesis-root "$GENESIS_VALIDATORS_ROOT"
```

The client checks every seed against the cache and file imports before
sending any datagram. Invalid records, stale or quarantined sequences,
duplicate discovery IDs and duplicate selected UDP endpoints reject the
whole command. Each valid seed gets one concurrent lookup, an independent
deadline and the same distance list.

When at least one lookup completes, the client merges complete replies in
argument order and saves the directory once. A timeout or malformed reply
contributes no records, including any valid prefix. Eight seeds can return
at most 136 records in total. Repeated identities across complete replies
follow the [directory's sequence and conflict rules](PEER-DIRECTORY.md#signed-updates).
The input and directory capacity limits still apply. An import that exceeds
either limit leaves the previous cache intact.

For two or more seeds, the JSON `discovery` object has `succeeded` and
`failed` counts and an `attempts` array in argument order. Each success
uses the single-seed fields below. Each failure gives the signed seed's
`node_id` and an `error`. If every lookup fails, the command exits with
status 1, prints the attempts to stderr and leaves the cache unchanged.

## Follow signed neighbors

To expand a small pool, request two or three rounds and include at least
one nonzero distance. The explicit seeds count as round one. For example,
this command queries at most two additional peers after the two seeds.

```sh
build/beacon-peers --cache "$DIR" --discover "$SEED_A" --discover "$SEED_B" \
  --distances 0,255,256 --discovery-rounds 2 --timeout-ms 3000 \
  --discovery-skip previously-contacted.txt
```

The optional `--discovery-skip` file lists discovery node IDs from the
`node_id` fields, one 32-byte hex value per line, with or without `0x`.
Blank lines and repeated IDs are allowed. Supply at least one ID, at most
65,536 distinct IDs and at most 8 MiB of text. A listed explicit seed
rejects the command before any network traffic. A listed neighbor can
remain in the signed directory but cannot receive a discovery request.
This filter applies to discovery only.

After each round the client merges all complete replies before choosing
more peers. In ascending discovery ID order it considers records returned
by any complete lookup in this run. The exact signed record must still be
current and free of conflicts in the merged directory. A stale relay
cannot trigger a dial to a newer address held only in the cache. Every
new destination passes the original address and port checks. Each node
ID and selected UDP endpoint can receive at most one lookup over the
whole search, including attempts that time out. The search stops early
when no eligible candidates remain.

Each round uses the same distances and per-lookup timeout and contacts
at most the initial seed count. With eight seeds and three rounds the
maximum is 24 lookups, eight concurrent, and 408 returned records before
deduplication. All rounds share one atomic directory update. A failed
follow-up contributes no records. A capacity failure discards the entire
update. Role, fork and result limits apply to the final selection.

For `--discovery-rounds 2` or `3`, even a single seed uses the aggregate
`discovery` report. Its `rounds` field counts the rounds actually attempted.
Each entry in `attempts` has a one-based `round` and a `node_id`, including
failed attempts. Save those IDs to avoid contacting them on a later run.

### Remember discovery attempts across restarts

Pass the same `--discovery-log FILE` on successive runs to exclude earlier
discovery attempts, including timeouts. For example, after a search with
`SEED_A`, a new search starting with `SEED_B` can reuse the same log.

```sh
build/beacon-peers --cache "$DIR" --discover "$SEED_A" --distances 0,255,256 \
  --discovery-rounds 2 --discovery-log "$DIR/attempts.log"
build/beacon-peers --cache "$DIR" --discover "$SEED_B" --distances 0,255,256 \
  --discovery-rounds 2 --discovery-log "$DIR/attempts.log"
```

Choose a second seed whose discovery ID is absent from the log. A logged
explicit seed rejects the full batch before any UDP traffic. Logged IDs
remain ineligible for follow-up even if their ENR sequence changes.
The log tracks discovery IDs only. The same-socket check spans one run.
You can also combine the log with a separate read-only `--discovery-skip`
file. Neither option changes signed directory membership or libp2p selection.

The client locks the log exclusively during discovery and appends the
scheduled IDs in order. It syncs the file and containing directory before
starting each round. A crash can therefore reserve IDs before any packets
leave the host. A timeout or cache rollback keeps the reservations.
Only complete authenticated replies enter the separate peer cache.

Use a dedicated regular file in an existing directory. The client creates
the file if absent. An empty file starts a new history. Each entry is
`0x` followed by 64 lowercase hex digits and LF, with a limit of 65,536
unique entries. A populated log can also serve as a skip file on another
run. Duplicate, malformed or incomplete rows, a busy lock, a symbolic or
hard link, and paths shared with input files or the cache snapshot cause
an error. Preserve the file across runs and avoid editing or rotating it
during discovery.

## Verification and persistence

1. The CLI authenticates the seed before opening a connected UDP socket.
   A stale or quarantined seed cannot direct a lookup. The socket accepts
   responses only from the chosen address and port.
2. The [session](../src/discovery_session.cpp) starts the
   [discv5 handshake](https://github.com/ethereum/network-specs/blob/42ceb27d730e562009d3a18dd0737e334623f356/discovery/discv5/discv5-theory.md)
   and matches the WHOAREYOU challenge to its initial nonce. It includes
   a PING in the handshake. The peer must return an authenticated PONG
   with the matching request ID and a sequence at least as recent as the
   signed seed. The reported local endpoint is ignored.
3. One FINDNODE with a distinct request ID follows. Each
   [NODES message](../src/discovery_messages.cpp) must authenticate, use
   canonical RLP, and contain signed records at requested distances.
   The client rejects duplicate identities, repeated packet nonces,
   mismatched totals and a missing requested self record. A packet must
   fit the [63–1,280 byte wire limits](https://github.com/ethereum/network-specs/blob/42ceb27d730e562009d3a18dd0737e334623f356/discovery/discv5/discv5-wire.md).
4. The lookup accepts up to 16 neighbors. A multipart reply must carry
   at least one record per packet, so the packet limit is 16 or 17
   when distance zero is requested. The timeout covers the entire exchange.
   Larger signed records may require more than five packets. When
   requested, the responder's own record has one separate slot, matching
   [SigP's response construction](https://github.com/sigp/discv5/blob/8dc0696ff58b6af9d160067b0764ab871b9fae82/src/service.rs#L1056-L1091).
   A timeout or incomplete set discards that lookup. The client does not
   resend datagrams or request a second handshake.
5. A completed exchange feeds the [peer directory](PEER-DIRECTORY.md).
   When the supplied and returned records for one identity differ at the
   same sequence, the cache retains both and excludes that identity from
   selection. Independently verified neighbors remain eligible.

For one seed and one round the JSON `discovery` object reports the authenticated responder's node ID,
PONG sequence, NODES packet count and returned record count before
quarantine and role selection. The query provides no evidence of a relayed
peer's reachability, chain head, custody performance or libp2p session.
There is no inbound service, long-lived routing table or automatic handoff
to the [range client](RANGE-CLI.md).

## Interoperability tests

```sh
make -j4 test-discovery test-peer-directory test-peer-cli
make -j4 test-discovery-geth GETH=../eth-cl-refs/geth
```

The first command runs native wire, session, ENR directory and CLI tests.
The second requires Go 1.22 or later and the pinned go-ethereum v1.14.5
checkout in [references.tsv](../tools/references.tsv). Two independent
loopback tests use geth's [UDP service](../tests/discovery_geth.go)
and [wire codec](../tests/discovery_multipart.go). They check the decoded
message sequence, signed self updates, conflict retention, multipart
completion, the 16-neighbor boundary, stale records, invalid totals,
wrong IDs, unrequested distances and silent failures. The batch cases
check a silent seed alongside two responders, rejected duplicate identities
and endpoints, rollback on capacity exhaustion, and exclusion of an
oversized multipart reply between two full, valid sets.
The traversal fixture links three authenticated loopback responders.
It checks a repeated socket under another ID, a link back to the seed,
the skip list, stale and cache-only records, a partial follow-up timeout
and rollback on a capacity failure in round two. The attempt-log cases
also cover cross-process exclusion after timeout, relay suppression,
locking, damaged records, input aliases and retention after cache rollback.

## Live bootstrap results

One mainnet seed returned six NODES packets on December 30. The previous
five-packet ceiling rejected the exchange. After the change the same seed
returned 16 records across six packets. Four compatible TCP peers advertised
128, 128, 64 and 18 custody groups. The geth loopback test also checked
six packets and the extreme case of 17 packets carrying one record each.

On December 30, 2026 a GCP guest requested distances 0, 255 and 256 from
one [mainnet seed](https://github.com/eth-clients/mainnet/blob/8b2c59b0cc847907ff867c485491e8e22ea934c9/metadata/bootstrap_nodes.yaml)
and one [Hoodi seed](https://github.com/eth-clients/hoodi/blob/766d69ecc412b969d036535df8ef88e30e175113/metadata/bootstrap_nodes.yaml).
The table shows the two completed exchanges on the final build.
The [run record](results/discovery-2026-12-30.json) includes seed IDs,
genesis roots, epochs and snapshot digests.

| Network | NODES packets | Returned ENRs | Quarantined | UDP candidates | Consensus candidates | Custody candidates |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mainnet | 4 | 16 | 1 | 15 | 7 | 7 |
| Hoodi | 3 | 17 | 1 | 16 | 6 | 4 |

One other Hoodi seed timed out. An earlier Hoodi exchange hit the
16-record limit. After reserving a separate slot for the responder,
the final run included the responder and all 16 neighbors.
Both networks returned a self record that differed from its bootstrap
entry at sequence 1. Both pairs were quarantined and remained excluded on
reload. A second GCP guest used geth to validate all 35 signed records
in the two snapshots, including both versions of each seed, and confirmed
the logarithmic distances. No relayed addresses were dialed.

### Mainnet discovery with three seeds

On December 30 the [concurrent lookup](results/mainnet-15985696-discovery.json)
used distances 0, 255 and 256 with a six-second deadline per seed. Two
authenticated replies returned 16 and 17 signed records across nine
packets. The third seed timed out. The saved directory had 32 identities
including one quarantined conflict. Reloading the cache with the custody
filter at epoch 499,553 yielded 15 IPv4 TCP candidates. A subsequent
[range check](LIBP2P.md#peer-supplied-mainnet-columns) used explicit
peer IDs from that snapshot.
