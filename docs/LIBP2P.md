# Native libp2p requests

The C++ requester opens one outbound TCP connection to a named Ethereum peer. It authenticates the peer against its signed Ethereum node record (ENR), exchanges Status, then opens a fresh stream for each request. This supports a bounded [range sync](RANGE-CLI.md), [light client sync](LIGHT-REQ.md) or [historical backfill](BACKFILL.md). The requester uses OpenSSL 3. Only the interoperability tests need Go.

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

* To use the [signed directory](PEER-DIRECTORY.md), replace `--peer-enr "$ENR"` with `--peer-cache "$DIR" --peer-id "$ID"`. Use the directory written by `beacon-peers --cache "$DIR"`. The requester takes a read-only snapshot and rechecks the signatures, quarantine, consensus role and fork. It contacts only the requested identities.
* Repeat either `--peer-id` or `--peer-enr` to select up to eight distinct candidates in the order given. Use one source type per run. An invalid record or endpoint fails input validation. A failed connection or Status exchange can advance to the next candidate. After selection the entire range stays on one connection. A later transport error ends the run.
* The clock defaults to the target slot. Set `--current-slot` for a peer ahead of the chosen tip. Its Status must be consistent with the negotiation fork and local finality checks. A newer head alone cannot authenticate a historical target.
* Add `--by-head` for descending ancestry requests. The peer must support that method. The default uses forward ranges.
* The command prints the selected `libp2p_peer`, total `status_requests` and zero-based `selected_peer`. Error messages identify the connection stage, protocol and number of accepted response chunks. A reset fails the stream even after a complete chunk.

## Connection behavior

The [TCP implementation](../src/libp2p.cpp) follows the [consensus networking specification](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#encryption-and-identification).

1. Read a numeric IPv4 or IPv6 address and TCP port above 1024 from the ENR. Prefer IPv4 if both are present. The [address policy](../src/p2p_address.hpp) excludes local and special-use destinations by default. `--allow-loopback` restricts every address to `127.0.0.1` or `::1` for controlled tests.
2. Select `/noise` via multistream-select 1.0. The [Noise XX initiator](../src/libp2p_noise.cpp) checks the peer's secp256k1 identity and its signature binding the Noise static key to that identity. The requester generates a fresh in-memory identity per connection. It does not use validator keys.
3. Offer [Yamux](../src/libp2p_yamux.cpp) first and [Mplex](../src/libp2p_mplex.cpp) second. Negotiate the Ethereum protocol on each stream, write the request and close the write half. The deadline covers setup, negotiation and reply processing for that request. The receiver bounds framing and reads through clean EOF.
4. Start with Status v1 before Fulu or v2 from Fulu. A light-only client supplies its network's genesis block root and advertises slot zero before bootstrap. Backfill derives its head and finality from the trusted registry. The archive responder and Unix socket modes remain available separately.

Peer-initiated streams are refused. The requester has no QUIC transport, inbound server, persistent identity, automatic peer maintenance or live gossip. A public mainnet peer authenticated and negotiated Yamux and Status v2 on December 30. It reset the stream before any Status chunk was accepted. The reason remains unknown. No checkpoint was written.

## Checked replays

Run the unit tests and build the [Go responder](../tests/libp2p_native.go) using the pinned Prysm dependency graph. The December 30 GCP runs used Go 1.26.10 and go-libp2p v0.55.0. The Go host terminates transport on loopback, records method IDs and connection numbers and forwards requests to a separate C++ archive responder.

```sh
make -j4 test-libp2p orb-tests
make build/libp2p-native PRYSM=../eth-cl-refs/prysm
python3 -B tests/libp2p_replay.py build "$START" "$EXPECTED" "$RANGE" \
  --anchor-root "$START_STATE_ROOT" --target-root "$BLOCK_ROOT" \
  --state-root "$POST_STATE_ROOT" --slot "$TARGET_SLOT" --fork-id "$FORK_ID" \
  --setup "$SETUP" --columns "$RANGE/columns" --checkpoint next.ssz
```

Use a saved [archive range](ARCHIVE.md) with the expected manifest and columns. Supply the ENR fork ID as 16 bytes of hex without the prefix. The mainnet runs used `8c9f62fe0700000000b7070000000000`. The [driver](../tests/libp2p_replay.py) checks each connection, method sequence, block and sidecar counts, peer ID and final SSZ bytes.

| Mainnet replay | Transport | Signed blocks | Sidecars | Cell proofs | Streams |
| --- | --- | ---: | ---: | ---: | ---: |
| 15982592 → 15982656, `--by-head --mplex` | IPv4, Mplex | 64 | 3,520 | 25,408 | 60 |
| 15982656 → 15982688, `--ipv6` | IPv6, Yamux | 32 | 1,792 | 14,656 | 31 |

The second process loaded the first checkpoint and connected to a new identity. Both checkpoints matched the independent SigP states byte for byte. The [transport record](results/mainnet-15982688-libp2p.json) links to the [earlier proof and capture](results/mainnet-15982688-finality.json). The earlier follower checked sync committee finality. The transport replay used those trusted roots, archived mainnet data and no execution client.

Six [Orb runner suites](ORB-TESTS.md#verified-coverage-on-december-30-2026) exercised the native transport, including paired execution against a disposable Bogota-capable `eth-cpp`. The column test checked each request hash and both payloads at slots 7813 and 7814 using 128 sidecars per run.
