# Beacon API route inventory

The [inventory](../tools/api-inventory.py) compares the [pinned OpenAPI definition](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/beacon-node-oapi.yaml) with [beacon-rest dispatch](../src/rest_main.cpp). Each HTTP method and versioned path counts once. A match means the source contains a recognized dispatch branch. It says nothing about response correctness, supported forks, historical data, or live operation. For example, the event route serves only the [documented topics](REST.md#follow-events).

Dispatch found for at least one operation on **76 of 86 paths**.

| Group | Operations | Routed | Unmatched |
| --- | ---: | ---: | ---: |
| Blocks, payloads and genesis | 14 | 10 | 4 |
| Config | 3 | 3 | 0 |
| Debug | 5 | 5 | 0 |
| Events | 1 | 1 | 0 |
| Light client | 4 | 4 | 0 |
| Node | 8 | 7 | 1 |
| Operation pool | 13 | 11 | 2 |
| Rewards | 3 | 3 | 0 |
| States | 20 | 20 | 0 |
| Validator | 23 | 18 | 5 |
| **Total** | **94** | **82** | **12** |

Inventory SHA-256 `78e63a1ccf65ab1cf4ff2f6caae2051f9a07cfec571f7aee15b8d5c3020a2ed8`

## Main gaps

- **Validator and pool** operations account for seven unmatched entries. These include block production, aggregate attestation submission and two pool submissions. [Imported pools](REST.md#operation-pools) support six GET operations. [Proposer slashings](REST.md#proposer-slashing-submission), [attester slashings](REST.md#attester-slashing-submission), [BLS changes](REST.md#bls-change-submission), [voluntary exits](REST.md#voluntary-exit-submission), [sync committee messages](REST.md#sync-committee-message-submission) and [signed contributions](REST.md#signed-sync-contribution-submission) require an external loopback publisher for gossip. Aggregate and sync contribution lookups use signed votes for the loaded checkpoint and return 503 for a matching optimistic head. [Committee subscriptions](REST.md#committee-subscriptions) require a separate loopback service for subnet discovery and gossip. [Distributed validator selections](REST.md#distributed-validator-selections) require local middleware to combine partial proofs. Payload attestation data requires a local observation for the requested slot. The [unsigned envelope](REST.md#local-validator-envelope) requires a static self-build request. [Proposer preparation](REST.md#preparing-pre-gloas-proposers) keeps fee recipients in memory on an explicitly enabled local listener. [Validator registration](REST.md#pre-gloas-builder-registrations) checks signed messages and forwards eligible registrations to a configured loopback builder before Gloas.
- **Blocks and payloads** lack publication of full or blinded blocks, execution bids and envelopes. The [proposer preferences query](REST.md#signed-proposer-preferences) requires an imported snapshot.
- **Node** supports [network identity](#network-identity) and [peer lists, individual peers and counts](#peer-snapshots) from static captures. The V2 version endpoint remains unavailable. The pinned [client code list](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/types/primitive.yaml) has no entry for this client.

The three debug routes for heads and fork choice require [a verified archive](REST.md#archive-fork-choice). They describe the replayed branch and cannot reconstruct a live peer view.

The [sync committee rewards route](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/beacon/rewards/sync_committee.yaml) can read signed blocks in a verified archive across epoch, committee and fork changes from Altair through Heze. Replay records the seat reward for each observed epoch and the ordered validator indices and BLS identities for each period. Each request checks the archived block file again before counting votes. Missed slots and unsigned anchors have no reward record.

## Network identity

In static checkpoint mode, `--identity-snapshot FILE` serves a captured [GET /eth/v1/node/identity](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/node/identity.yaml) response. The public ENR authenticates the advertised identity and addresses. A snapshot cannot establish current connectivity, ownership of the key or control of the advertised addresses. The server accepts no private key and makes no connection to the recorded node. Without a capture the endpoint returns 503. The option conflicts with `--follow-source`.

Provide a JSON file up to 16 KiB. A compact capture needs only `data.enr` and `data.metadata.seq_number`. Use the actual decimal string from the captured metadata. The [metadata sequence](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/phase0/p2p-interface.md#metadata) is independent of the ENR sequence and the signature does not authenticate it.

```sh
jq '{data: {enr: .data.enr, metadata: {seq_number: .data.metadata.seq_number}}}' node.json > identity.json
build/beacon-rest --config "$CONFIG" --state-root "$STATE_ROOT" --identity-snapshot identity.json checkpoint.ssz
```

At startup the server verifies the ENR signature and checks the current fork digest against the checkpoint. It derives the libp2p peer ID, TCP and QUIC multiaddresses, discovery addresses and attestation subnet bits. It requires signed sync subnet bits from Altair through Heze and checks custody metadata from Fulu. The same file may include the complete response if its fields agree with the signed record. Conflicting fields, duplicate JSON keys, unknown fields and a peer list containing the node itself fail startup. Reads return the verified snapshot until shutdown.

The [REST tests](../tests/rest.py) use `build/beacon` and `build/beacon-rest` with `--refs` to combine a signed public Holešky ENR with a disposable minimal Deneb state. They check both capture formats, the separate metadata sequence, address validation and startup rejection on inconsistent input.

## Peer snapshots

In static checkpoint mode, add `--peer-snapshot FILE` to `beacon-rest` to serve a captured [GET /eth/v1/node/peers response](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/node/peers.yaml). The file must contain a JSON object with `data` and `meta.count` matching the number of records. The limit is 4 MiB and 4,096 unique peers. Each row must supply the five standard fields. This importer requires a signed ENR, a matching peer ID and a last-seen address among the advertised TCP or QUIC multiaddresses including the `/p2p/` suffix. The operator supplies the observed state and direction. An ENR cannot attest to either one.

Use `GET /eth/v1/node/peers?state=connecting,connected&direction=outbound` to filter the list. Repeated or comma-separated values within one key form a union. Both filters must match. `GET /eth/v1/node/peer_count` returns the four state totals across all rows.

[GET /eth/v1/node/peers/{peer_id}](https://github.com/ethereum/beacon-APIs/blob/21bc2c853978ec286b85a98e0eaf07546048d4d5/apis/node/peer.yaml) returns the indexed row under `data`, including disconnected peers. Supply the bare base58btc peer ID. A malformed multihash returns 400. An identity or SHA-256 multihash absent from the capture returns 404. The server reads the file once at startup. All three routes describe the capture only and return 503 for valid requests without one.

## Reproduce offline

```sh
python3 -B tests/api_inventory.py
python3 -B tools/api-inventory.py ../eth-cl-refs/beacon-APIs
python3 -B tools/api-inventory.py ../eth-cl-refs/beacon-APIs --check
```

The standard-library tests use synthetic definitions and local source. The tool verifies the revision in [references.tsv](../tools/references.tsv) and a content digest over the OpenAPI index and 86 local path files. Use `--list-files` for their relative names. The default report lists every unmatched operation. Use `--json` for all operations. The `--check` mode compares the table and a digest of the sorted operation records, catching changes even when totals are unchanged.

The scanner normalizes parameter names only when they fill a segment. It keeps the HTTP method, version, segment count and fixed suffixes. It recognizes the current C++ method gates, exact comparisons and selected prefix handlers. A new dispatch idiom can be missed, and a branch can be unreachable or return an error for particular inputs. Review changes to the source layout, method gates or pinned YAML structure before updating the baseline. See the [fixture tests](UPSTREAM-REST.md) for actual HTTP behavior.
