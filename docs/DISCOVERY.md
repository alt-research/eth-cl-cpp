# Outbound discovery v5.1

`beacon-peers` can contact one explicitly supplied [signed Ethereum node
record](ENR.md) over UDP. It uses a fresh, in-memory discovery identity.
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
no neighbors. The client still imports the authenticated seed. It never
contacts advertised neighbors automatically.

The default timeout is 2,000 ms. The accepted range is 1 to 10,000 ms
for the whole exchange. The [UDP client](../src/discovery.cpp) prefers a
signed IPv4 UDP endpoint and otherwise uses IPv6. The address policy
excludes loopback, private and several special-use ranges and requires
UDP ports above 1024. For local tests `--allow-loopback` restricts the
exchange and returned ENRs to 127.0.0.1 or ::1. The option cannot be
combined with public seeds. Run HTTP identity imports separately.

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
   A timeout or incomplete set preserves the previous cache. The client
   does not resend datagrams or request a second handshake.
5. A completed exchange feeds the [peer directory](PEER-DIRECTORY.md).
   When the supplied and returned records for one identity differ at the
   same sequence, the cache retains both and excludes that identity from
   selection. Independently verified neighbors remain eligible.

The JSON `discovery` object reports the authenticated responder's node ID,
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
wrong IDs, unrequested distances and silent failures. Both passed on
Linux x86-64 with release and ASan/UBSan C++ builds.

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
