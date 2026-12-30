# Consensus tests and client fixtures

The combined run covers **97,952 cases**. The release contributes 96,365 cases and five other sources contribute 1,587. The client-specific checks are reported separately because some reuse consensus fixtures and some check historical behavior. The archived [Mac ARM64](results/conformance-arm64.txt) and [Linux x86-64](results/conformance-x86_64.txt) summaries include the earlier 74 client groups. The [updated client audit](results/client-audit-76.txt) adds the two Ream JSON groups.

## Consensus release

The four archives from [consensus-specs v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3) contain **96,365 cases** under `minimal`, `mainnet` and `general`. The total counts fixture directories once, regardless of how many blocks, messages and assertions each contains. It excludes generator source and test-format documentation.

| Runner | Coverage | Passed on each host |
| --- | --- | ---: |
| conformance | Static SSZ, operations, epochs, genesis, transitions, rewards, shuffling, sanity, finality and random | 79,445 |
| conformance | Merkle branches, light sync and ranking | 144 |
| conformance | Custody groups and columns | 128 |
| conformance | General BLS | 21 |
| branches | Fork choice and optimistic sync | 990 |
| branches | Randomized fork-choice compliance | 10,304 |
| branches | Fast confirmation | 1,686 |
| branches | Gossip | 3,629 |
| branches | Light-client data collection | 18 |
| **Total** | | **96,365** |

Run from the repository root. The vector script verifies compressed archives against the pinned SHA-256 digests. Use a fresh output directory. Each runner exits with an error on failure, an empty selection or an unexpected suite total when run via the release script.

```sh
make -j6 all test
tools/vectors.sh ../vectors
JOBS=6 tools/check-release.sh build ../vectors/tests build/release
build/branches ../vectors/tests minimal/izar/networking/gossip_beacon_block
python3 -B tests/gossip_roots.py build/branches ../vectors/tests
```

The [parallel release driver](DEVELOPMENT.md#scheduling-the-full-release) checks 121 group counts and records per-group time. The last argument to `tools/check-release.sh` can be a separate directory for the extracted compliance `tests` tree. Case errors are under the result directory in per-suite `.err` files. A test's BLS override, mock Engine verdict or supplied clock applies only within its fixture. The gossip runner separates errors decoding the input from the decision on the message. The light collector compares exact SSZ bytes and fork identifiers.

The [networking generator](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/tests/core/pyspec/eth_consensus_specs/test/helpers/gossip.py#L215-L221) puts each object's full SSZ root in its filename. The [gossip runner](../tests/gossip.inc) now checks these roots before evaluating the expected verdict. The check includes the outer signature of a signed block. Fork choice still uses the unsigned block message root. The [negative test](../tests/gossip_roots.py) changes six filename roots in temporary copies of two Izar timelines while preserving the SSZ bytes. These extra checks are separate from the 3,629 release cases.

The [pruning comparison](PRUNING.md) reruns six Fulu, Gloas and Izar timelines and adds synthetic probes after the official expectations pass. These repeats and the signed Orb replay are outside the release count.

## Supplemental suites

The [download script](../tools/extra-vectors.sh) checks SHA-256 digests before extraction. It requires `unzip` in addition to the release prerequisites. The combined runner checks the suite counts to catch partial downloads. A separate extracted compliance directory may be passed as the fifth argument.

```sh
tools/extra-vectors.sh ../extra
build/extra ../extra
JOBS=6 tools/check-all.sh build ../vectors/tests ../extra build/combined
```

| Source | Assertions | Passed on each host |
| --- | --- | ---: |
| [Slashing protection v5.3.0](https://github.com/eth-clients/slashing-protection-interchange-tests/tree/v5.3.0) | EIP-3076 v5 history import, signing decisions and re-export | 38 |
| [EIP-4881](https://github.com/ethereum/EIPs/tree/master/assets/eip-4881) | Incremental deposit roots, snapshot contents, restoration and corrupted roots | 512 |
| [bls12-381-tests v0.1.2](https://github.com/ethereum/bls12-381-tests/releases/tag/v0.1.2) | BLS encoding, aggregation and verification via blst | 98 |
| [cryptography-specs v0.1.0](https://github.com/ethereum/cryptography-specs/releases/tag/v0.1.0) | BLS operations | 20 |
| Same cryptography release | KZG proofs, blobs, cells and recovery via c-kzg | 344 |
| [ssz-specs v0.2.0](https://github.com/ethereum/ssz-specs/releases/tag/v0.2.0) | Dynamic SSZ types, encoding, roots, paths, compatibility and invalid inputs | 575 |
| **Supplemental total** | | **1,587** |

The EIP-3076 fixture adapter implements the minimal history policy. It rejects the wrong genesis root, malformed or ambiguous JSON and conflicting votes. It keeps records in memory and provides no durable signing service. The snapshot helper requires the caller to choose a finalized prefix. The [dynamic SSZ adapter](../tests/schema.cpp) shares hashing and byte readers with the client. The node itself uses static type visitors. For BLS batch fixtures the harness checks each member individually.

## Client repositories

The [reference manifest](../tools/references.tsv) pins 28 checkouts, including two revisions each of eth-cl-rattle and eth-cpp. The [C++ fixture runner](../tests/clients.cpp) passed **76 grouped checks**. The [fork-choice runner](../tests/branches.cpp) separately passed **32 Teku scenarios**. The audit verified **665 client SSZ files** across 11 repositories and **19 builder-specs SSZ examples**. Files, grouped checks and scenarios measure different things and overlap. They are all separate from the 97,952-case total.

These checks exercise C++ code using upstream inputs and assertions. They cover only part of the clients' native unit, integration, database, validator, networking and fuzz suites. Many of those tests require a client-specific process, API, storage engine or language runtime.

The [Beacon API light client checks](LIGHT-JSON.md#test-coverage) replay seven pinned Ethrex Sepolia JSON files in 43 CLI runs. A further 60 runs exercise finality advancement and rejection cases in JSON, SSZ and Snappy SSZ. The decoder comparison covers 4,096 existing SSZ cases from Altair to Heze. The Ethrex files are separate from the SSZ inventory and the 4,096 cases already count toward the release total.

The [historical Beacon REST adapter](UPSTREAM-REST.md) matches 212 of 244 Nimbus rules and four of seven Lodestar queries against Grandine's mainnet genesis state. It also asserts the 35 differences separately, including unknown validator handling and GET list limits.

The [validator shuffle adapter](UPSTREAM-EXTRA.md) adds 214 expected permutations from Caplin, Prysm and Lodestar, 30 empty-list checks and 60 list-versus-index comparisons from Lighthouse. These checks are separate from the SSZ inventory and official release totals.

The [duty adapter](UPSTREAM-DUTIES.md) adds 85 checks from Lodestar, Prysm, Grandine and Lighthouse, including proposer and sync committee selection, PTC positions and lookahead.

The [fork adapter](UPSTREAM-FORKS.md) checks 38 source fixtures from Ethrex, Lodestar, Grandine and Rattle. It also exercises seven proof layouts, 52 derived fork digests and five derived domains. A separate sentinel case records a difference from Ethrex at the maximum uint64 epoch.

The [validator and withdrawal adapter](UPSTREAM-CONSENSUS.md) checks 48 upstream expectations across Lodestar, Prysm, Teku and Erigon. It also runs four independently derived comparisons and seven controls. Those cases are separate from the release counts.

The [network adapter](UPSTREAM-NETWORK.md) checks 79 upstream cases from Lambda, Nimbus, Teku and Prysm. The C++ decoder rejects one additional oversized Prysm input before computing a message ID. That difference and the local negative controls are counted separately.

Two of the grouped checks use Ream's [Beacon API serialization examples](https://github.com/ReamLabs/ream/blob/56ce00936406169e19ab2da0772e12608a2ed404/testing/beacon-api/tests/serialization.rs). The [C++ adapter](../tests/ream_api.inc) checks the JSON digests, the complete SSZ round trip, hash tree roots and proofs. The Electra signed block encodes to 4,420 bytes and the Fulu state to 2,738,380 bytes. These synthetic examples exercise serialization. The Sepolia test separately checks signed transitions. The two JSON inputs are required companion files and do not change the SSZ inventory count.

### Reproduce the audit

Build with zlib development headers (`zlib1g-dev` on Ubuntu). The audit needs Python 3.9 or later, Git and the `zstd` command.

```sh
make -j6 all test
tools/references.sh ../refs
python3 tools/check-clients.py build ../refs --save-inventory build/fixtures.json
python3 -B tests/ream_vectors.py ../refs
build/reqresp ../refs
build/reqresp --upstream ../refs
make test-upstream-extra UPSTREAM_EXTRA_REFS=../refs
make test-upstream-duties UPSTREAM_DUTIES_REFS=../refs
make test-upstream-network UPSTREAM_NETWORK_REFS=../refs
make test-upstream-forks UPSTREAM_FORKS_REFS=../refs
make test-upstream-consensus UPSTREAM_CONSENSUS_REFS=../refs
make test-upstream-rest UPSTREAM_REST_REFS=../refs
python3 -B tests/ethrex_finality.py build/light ../refs
```

The [Python reference encoder](../tests/ream_vectors.py) regenerates the expected SSZ digests and roots independently of C++ from Ream's `testing/beacon-api/tests/assets/block.json` and `state.json`.

The [audit script](../tools/check-clients.py) checks repository revisions, reads each selected file's Git blob ID from the pinned tree and verifies the bytes on disk. It compares the inventory against successful file reads recorded by `build/clients ../refs --trace` and the compressed genesis checks below. It fails on an unread file, a content mismatch or a changed number of grouped checks or Teku scenarios. The recorded inventory SHA-256 is `6b0a7db527c83db5890270c29a5f9510dd87c39f5fd00f6a3db9da9cab9dadad`.

On a second machine with the same fixture files and directory layout, pass `--read-inventory build/fixtures.json` in place of `--save-inventory` to use a trusted export. Compare the printed inventory digest with the one from the original machine. The export carries file names and Git blob IDs. The fixture contents, including companion JSON, YAML and fuzz inputs, are still needed.

### Inventory and coverage

The inventory selects tracked files ending in `.ssz`, `.ssz_snappy`, `.ssz.snappy`, `.ssz.zip`, `.ssz.gz` or `.ssz.zst`. It restricts Erigon to `cl/`, excludes nine Ream Lean signing-key assets, and excludes Ethlambda's ignored Lean devnet 3 `crates/net/p2p/test_data/signed_block.ssz`. The Nimbus genesis symlink is checked against its pinned mainnet submodule and read from the matching mainnet checkout. Different paths can hold identical data. The table counts each selected path once. It also describes companion inputs whose names fall outside those suffixes.

| Client | SSZ files | Inputs and assertions |
| --- | ---: | --- |
| Lighthouse | 8 | Three zipped genesis states, 152 integer encodings, blob and cell generation, 128 columns each for Fulu and Gloas, proofs, bad-index and framing controls |
| Prysm | 12 | Altona, mainnet and Capella genesis, embedded mainnet bytes, BeaconFuzz 78 and 91, bad offset, 16,384-validator block and epoch, validator custody |
| Nimbus | 6 | Mainnet genesis, Capella bootstrap, 21 range updates with tampered-vote controls, finality and optimistic updates, optimistic signature slot |
| Teku | 161 | Genesis states, CLI replay from slot 7 to 10, six benchmark archives, issue 2345, 13 minimal fuzz cases, 101 cached fork-choice records, Sepolia envelope, Fulu KZG column, cell generation, framing, custody and fork digests |
| Lodestar | 2 | Sepolia envelope, fork digests, custody, 178 SSZ seeds, nine signed blocks, 72 BLS seeds, six blob and cell fixtures, 32 Snappy inputs, six recorded messages and a framed Goerli block |
| Grandine | 1 | Mainnet genesis and Glamsterdam devnet 8 envelope at slot 653,401, including transaction root, requests and execution hash |
| Erigon Caplin | 439 | Twelve chain scenarios, 11 Bellatrix epoch steps, state roots, snapshots, Gnosis Deneb, Capella withdrawals, Phase 0 and Altair fork choice, Deneb blob service and five compressed genesis states |
| Ream | 7 | Sepolia ancestor and grandparent encodings, grandparent root, two signed blocks after slot 9,552,074, intermediate post-state, blob inclusion and proof |
| Lambda Ethereum Consensus | 3 | Electra proposer fixture round trips, blob storage round trip and rejection of its out-of-range network index |
| Nethermind | 21 | Five Gloas objects, 12 light-client objects, three Electra state proofs, four gossip message IDs, topic rotation and a Gnosis committee rollover |
| Ethlambda | 5 | Mainnet genesis, four builder example copies, 23 SSZ seeds, 36 EthLib custody and sampling vectors, 57 ranking and proof-path vectors, six request and response inputs and five gossip inputs |
| **Client total** | **665** | |

The eight compressed genesis inputs cover mainnet, Sepolia, Gnosis, Chiado and Bloatnet. The audit runs `beacon state` against the expected roots from Caplin, requires slot zero and compares the saved SSZ byte for byte. It also compares repeated copies across clients. For Teku's minimal Gloas genesis, the test checks the retained Phase 0 validator registry root and the genesis block root after slot processing.

The [preset checks](../tests/other_fixtures.cpp) load both network configuration files and compare the resulting settings with the C++ defaults. They verify every one of the **87 numeric fields per preset** across the ten scheduled forks from Phase 0 through Izar, for both mainnet and minimal. This does not establish support for separate draft EIP configurations.

### Builder and network examples

The [builder adapter](../tests/builder.cpp) compares all **19 paired JSON and SSZ examples** from [builder-specs fce6446](https://github.com/ethereum/builder-specs/tree/fce64468a81a87892d7cb9b4858272bb3d010e50/examples) across Bellatrix through Gloas. Ethlambda's four copies must match their corresponding examples byte for byte. The examples contain placeholder roots. For the unblinding check, the adapter derives a consistent header from each payload, compares the signed message roots, and verifies that changing one transaction causes rejection. Other controls cover a missing bundle proof and an oversized builder authentication message. These checks do not contact a relay.

The [request and response tests](REQRESP.md) cover 47 exchanges and 59 rejection cases across 23 protocol IDs, including fork digests, range ancestry, root matching, limits and terminal errors. The optional reference run checks Lighthouse and Lodestar messages from eth-cl-rattle. The [direct client fixtures](REQRESP.md#direct-client-fixtures) add 13 accepted and 34 rejected sequences from Lodestar, Teku and Prysm, plus 15 Lighthouse request shapes across nine fork contexts. The [read-only Beacon API](REST.md) has separate checkpoint and HTTP tests. These checks run offline.

### Expected rejections and historical fixtures

- The [archive adapter](../tests/archive.cpp) checks SSZ encoding, slot order and parent links for 3,368 blocks across five intact Teku benchmark archives. The pinned `blocks_1Epochs_32BlocksPerEpoch_1800000Validators.ssz.gz` ends mid-record. The test requires a truncation error and uses no blocks from that file.
- Three Caplin Gloas transition fixtures use an older availability bit at slot 64. Ordinary import must reject their state roots. A test-only replay restores the historical bit and compares the resulting post-state byte for byte. Two other Gloas cases, `attestation` and `missed_slot_payload_availability`, supply no separate post-state. Their signed blocks commit to the expected state roots.
- Two Caplin Deneb states contain 16 surplus bytes in the execution payload header. The production SSZ decoder must reject both. A test-only adapter removes the gap and corrects the offsets for round trips and comparison with the published Merkle root where supplied.
- The Lodestar BLS seeds have no validity labels. The adapter checks canonical re-encoding of accepted points. One historical Heze block uses an obsolete bid and request layout. The adapter requires its rejection and rejection of all nine truncated blocks.
- Teku fuzz and Prysm BeaconFuzz tests use upstream signature settings. The Gnosis rollover test checks a committee transition, signed finality, execution block hashes and execution state roots with capture-specific parameters. These tests do not add a complete Gnosis network profile.

See [results](RESULTS.md) for differential comparisons against Lighthouse, Nimbus, Prysm and Teku outputs, and [Orbit](ORBIT.md) for authenticated replay with eth-cpp.
