# Signed peer directory

[PeerDirectory](../include/cl/peer_directory.hpp) keeps a bounded set of public [Ethereum node records](ENR.md) indexed by discovery node ID. It accepts canonical signed `enr:` strings through `add`. The default capacity is 1,024 identities. A caller can choose a capacity from 1 through 65,536. Every submission goes through the ENR signature verifier, including stale records and submissions to a full directory. Malformed records throw `cl::Invalid`.

## Verify a list or API identity

```sh
make -j4 build/beacon-peers
build/beacon-peers --cache build/peers-mainnet ../eth-cl-refs/mainnet/metadata/bootstrap_nodes.yaml
build/beacon-peers --cache build/peers-mainnet --beacon "$BEACON"
build/beacon-peers --cache build/peers-mainnet --role consensus --limit 20 \
  --config ../eth-cl-refs/mainnet/metadata/config.yaml \
  --epoch "$EPOCH" --genesis-root "$GENESIS_VALIDATORS_ROOT"
```

The default `bootnode` role requires only a signed discovery endpoint.
For `consensus` and `custody`, supply the current epoch and the 32-byte genesis
validators root from independent trusted inputs. Pass the network configuration
to include its scheduled forks. Without a file the client uses its built-in
defaults. Keep different networks in separate dedicated cache directories.

File inputs accept one `enr:` per line, optional list dashes, simple quotes
and whitespace-separated `#` comments. A file whose first non-comment
line is `bootnodes:` uses the devnetctl format. Each list entry must
contain a signed `cl_enr`. The importer ignores unsigned IPs, generic
discovery records and execution records. Invalid entries abort the
whole import. On the pinned ethPandaOps files this selected all three
[Orb 2](https://github.com/ethpandaops/ethereum-devnets/blob/b796790f986737f3c8541eaf0f2171c2e4fd3980/networks/orb/devnet-2/config/bootnodes.yaml)
and both [Hegotá 1](https://github.com/ethpandaops/ethereum-devnets/blob/b796790f986737f3c8541eaf0f2171c2e4fd3980/networks/hegota/devnet-1/config/bootnodes.yaml)
consensus records. Selection proves neither reachability nor chain identity.

The parser accepts up to 32 files
of 8 MiB each and at most 131,072 new submissions including API responses.
Each of up to eight operator-supplied HTTP(S) base URLs receives one
[`GET /eth/v1/node/identity`](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/node/identity.yaml).
Responses are bounded to 256 KiB with a 15-second timeout. The client checks
the signed ENR and requires its derived libp2p ID to equal `data.peer_id`.
It ignores unsigned endpoint arrays. A matching response can still replay
someone else's signed record. It does not prove control of the HTTP service.

The JSON report counts stored identities and quarantines, plus duplicates,
conflicts, stale submissions and replacements during this import. Each selected
peer includes its signed record, sequence, discovery node ID, peer ID and
separate `discovery_addresses` (UDP) and `multiaddrs` (TCP or QUIC).
UDP-only bootnodes can have an empty transport address list.
`--limit` bounds the returned list independently of `--capacity`.

With `--cache DIR`, the command takes an exclusive nonblocking directory lock.
It verifies the snapshot checksum, canonical ordering and all ENR signatures
on every reload. After a complete import it syncs a temporary file, renames it
to `peers.enr`, then syncs the directory. Failed imports leave the previous
snapshot intact. A final directory sync error is reported after the rename.
The SHA-256 checksum detects accidental truncation, including a missing
conflict witness. The operator must protect the directory against deliberate
replacement or rollback to an older snapshot.

## Signed updates

| Result | Effect |
| --- | --- |
| `Added` | A new identity takes an available slot. |
| `Full` | A new identity cannot be admitted. The directory retains all sequence numbers. |
| `Stale` | A lower sequence leaves the entry unchanged. |
| `Duplicate` | An exact repeat of either stored signed record at the current sequence leaves the entry unchanged. |
| `Conflict` | A distinct signed record at the same sequence quarantines the identity for every role. |
| `Replaced` | A higher sequence replaces the entire record and clears any quarantine. Removed addresses disappear immediately. |

Updates to existing identities work at full capacity. The comparison uses unsigned sequence numbers without wraparound. The directory does not evict old entries, so a later stale address cannot return through a vacant slot. Conflicts are conservative. A different canonical signed string at the same sequence triggers quarantine even if the decoded endpoints match. The directory retains the original record and one signed conflict witness. Additional variants cannot increase memory use.

For persistence, iterate `entries()` in node ID order. Save each `text` and any nonempty `conflict_text` as separate lines. Reload every line through `add` before selecting peers, preserving capacity and treating `Full` as an incomplete restore. A saved list of selected peers alone loses quarantine and rollback protection. The application owns atomic replacement and protection against loading an older snapshot.

## Selecting candidates

Call `select(role, spec, epoch, genesis_validators_root, limit)` with an independent clock. Zero returns no entries. The maximum limit is 65,536. Results borrow the directory. Recompute them after a directory update or clock change. Callers must synchronize concurrent access.

* `Bootnode` requires an IP and UDP discovery port. UDP-only records and records for other forks remain useful for discovery. Entries sort by node ID.
* `Consensus` requires a TCP or QUIC endpoint and matching current consensus fork digest. An incomplete or different future schedule lowers preference until the boundary.
* `Custody` also requires active Fulu or later and eligible, network-specific custody metadata.

Consensus and custody selection prefer agreement on both the current and next fork, then agreement on the current fork only. Within each group, discovery node ID determines the order. This includes [scheduled blob-parameter changes](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#enr-structure). A fresh selection at the boundary excludes stale digests.

Selection operates offline. The optional [discv5 lookups](DISCOVERY.md#query-independent-seeds)
contact up to eight explicit seeds and import only complete replies.
[`--discovery-rounds`](DISCOVERY.md#follow-signed-neighbors) opts into
following signed neighbors for at most two additional rounds.
Cache-only records never trigger a lookup. A signature authenticates the publisher's
claim. Callers still enforce destination and admission policy, transport
identity, reachability, [Status](REQRESP.md) compatibility and data validation.

Pass `--peer-cache DIR` to [range-sync](RANGE-CLI.md#select-peers-from-a-signed-directory)
to allow up to eight consensus candidates from the verified directory.
The requester rechecks the cache under a shared lock and skips QUIC-only
records and prohibited TCP destinations before applying the limit.
Adding one or more `--peer-id ID` values pins the requester to the named
identities in the order supplied. Each must have a usable TCP endpoint.

## Regression

```sh
make -j4 test-enr test-peer-directory test-peer-cli
python3 -B tests/peer_cli.py build/beacon-peers --refs ../eth-cl-refs
```

On Linux x86-64 the [CLI checks](../tests/peer_cli.py) verified all 18
[mainnet records](https://github.com/eth-clients/mainnet/blob/8b2c59b0cc847907ff867c485491e8e22ea934c9/metadata/bootstrap_nodes.yaml)
and 8 [Hoodi records](https://github.com/eth-clients/hoodi/blob/766d69ecc412b969d036535df8ef88e30e175113/metadata/bootstrap_nodes.yaml)
in either input order. A separate import verified both Orb devnet 1 bootnodes.
The HTTP fixture is a loopback server. A separate live request to the
[PublicNode identity endpoint](https://ethereum-beacon-api.publicnode.com/eth/v1/node/identity)
on December 30, 2026 returned one signed record with a matching peer ID.
Using the genesis validators root from a checked mainnet state and the
pinned mainnet configuration at epoch 499,456, that record passed both the
consensus and custody filters. These checks never dialed the advertised
addresses or tested the node's actual custody.

Run `make -j2 test-peer-directory`. The [native test](../tests/peer_directory.cpp) uses [two signed records for one identity](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/src/discv5/identity/enr_test.zig#L216-L222) including the EIP-778 example, plus the signed TCP and Holesky QUIC records from the [ENR tests](ENR.md). The Holesky check uses the [Lighthouse genesis root](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/common/eth2_config/src/lib.rs) and Deneb version. A test fixture adjusts stored sequence numbers and network metadata to exercise replacement, rollback, fork ranking and custody without generating signatures.
