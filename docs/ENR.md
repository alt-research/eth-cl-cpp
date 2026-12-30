# Signed Ethereum node records

The [C++ ENR reader](../include/cl/enr.hpp) accepts public discovery records as canonical RLP bytes with `Enr::read` or unpadded `enr:` text with `Enr::parse`. Both return an owning record only after checking the v4 signature. Invalid records throw `cl::Invalid`. Parsing and address conversion perform no network I/O.

The [implementation](../src/enr.cpp) follows [EIP-778](https://eips.ethereum.org/EIPS/eip-778). It bounds records to 300 decoded bytes, checks canonical RLP lengths, strictly ordered keys and minimally encoded unsigned integers, and verifies the compact low-S signature over the Keccak-256 hash of the unsigned RLP list. OpenSSL 3 verifies the secp256k1 identity. Extension fields are included in the signature and skipped after checking RLP syntax, with a nesting cap of 32.

`node_id` contains the 32-byte Keccak digest of the uncompressed public key coordinates in discovery byte order. Reverse those bytes before passing the discovery integer to the SSZ little-endian custody helper. `peer_id()` returns the libp2p identifier derived from the compressed public key. `multiaddrs()` produces TCP and QUIC-v1 dial addresses for advertised numeric IPs. UDP discovery ports alone produce no dial address.

`discovery_addresses()` renders signed UDP endpoints separately, using
the [Beacon API multiaddress format](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/types/p2p.yaml).
An IPv6 address uses `udp6` when present and otherwise inherits `udp`.

## Peer selection

Supply a trusted network configuration, current epoch and genesis validators root to `enr_match`. A missing `eth2` field or a different current fork digest gives `Incompatible`. Use the [Phase 0 ENRForkID](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#enr-structure) and [Fulu discovery rules](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/fulu/p2p-interface.md#enr-structure) to interpret the other outcomes.

* `CurrentAndNext` means the current digest, next activation epoch, version and required next fork digest agree. The next activation includes blob-parameter-only changes.
* `Current` means the current digest agrees but the future schedule is different or incomplete. The peer remains usable until the boundary. Repeat the check with a fresh record at that point.

These results cover fork compatibility only. Networks without a scheduled Fulu activation ignore `nfd`. Once Fulu has an activation epoch, the comparison includes `nfd` even before activation. If the schedule has no later fork, the expected value is four zero bytes.

`enr_metadata_valid` checks the consensus metadata separately. A scheduled Fulu requires both `nfd` and a custody group count between the network's `CUSTODY_REQUIREMENT` and `NUMBER_OF_CUSTODY_GROUPS`, inclusive. This follows the [Lighthouse custody bounds](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/beacon_node/lighthouse_network/src/discovery/enr.rs#L74-L85). The count uses the peer minimum. After [Izar activates](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/p2p-interface.md#enr-structure), the eight-byte attestation bitfield must have exactly bit zero set and the `syncnets` field must be absent. The C++ record preserves the distinction between absence and an explicitly encoded zero.

`enr_custody_eligible` requires active Fulu or later, valid metadata and a matching current fork digest. A different future digest remains advisory. A signed address and custody claim still require independent checks. Callers handle destination policy, sequence tracking, endpoint reachability, authenticated transport, the [Status handshake](REQRESP.md) and actual data verification. This component does not initiate discovery, dial addresses or run a peer pool.

For [column selection](RANGE-CLI.md#select-column-indices) from a peer
explicitly named by ID or ENR, `enr_explicit_custody_hint` also accepts a
legacy zero `syncnets` byte on Izar. The public Orb peer still encoded
that byte. The field has no role in computing the column indices.
All other metadata checks apply, including the current fork, subnet bit
and custody bounds. The directory and automatic custody selection still
exclude these records. The hint gives no credit for unverified data.

The [signed peer directory](PEER-DIRECTORY.md) manages record updates and
quarantines conflicting claims before selecting candidates. An explicit
[discv5 lookup](DISCOVERY.md) can populate it from a signed UDP seed.

## Offline regression

With OpenSSL 3 and the project's existing dependencies, run

```sh
make -j2 test-enr
```

The [native test](../tests/enr.cpp) embeds four public signed records. The [Lodestar networking test](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/packages/beacon-node/test/unit/network/util.test.ts#L36-L56) supplies the exact TCP multiaddress and UDP-only control. The [EIP-778 sample](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/src/discv5/identity/enr_test.zig#L42-L65) supplies the discovery ID and loopback endpoint, and the [Teku interoperability sample](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/src/discv5/identity/enr_test.zig#L190-L200) supplies separate QUIC and discovery ports. An altered port checks signature binding. Additional controls cover malformed framing, field ordering, integer canonicality and synthetic Fulu schedule changes.
