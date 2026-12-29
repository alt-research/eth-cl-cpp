# Consensus tests and client fixtures

## Consensus release

The four archives from [consensus-specs v1.7.3](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3) contain **96,365 cases** under `minimal`, `mainnet` and `general`. The total counts fixture directories once, regardless of how many blocks, messages and assertions each contains. It excludes generator source and test-format documentation.

| Runner | Coverage | Mac ARM64 passed |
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
```

The last argument to `tools/check-release.sh` can be a separate directory for the extracted compliance `tests` tree. Case errors are under the result directory in per-suite `.err` files. A test's BLS override, mock Engine verdict or supplied clock applies only within its fixture. The gossip runner separates errors decoding the input from the decision on the message. The light collector compares exact SSZ bytes and fork identifiers.

## Client repositories

```sh
tools/references.sh ../refs
build/clients ../refs
build/branches --teku ../refs/teku/fork-choice-tests/src/integration-test/resources
```

The [reference manifest](../tools/references.tsv) pins the revisions. The [C++ fixture runner](../tests/clients.cpp) passed **33 grouped checks**. The [fork-choice runner](../tests/branches.cpp) also passed **32 Teku scenarios**. These are separate from the release total. Each row below lists the specific material adapted or imported. The clients' complete language-specific unit, integration, fuzz, database, networking and validator suites have not been ported.

| Client | Inputs and assertions |
| --- | --- |
| Grandine | Mainnet genesis SSZ and root |
| Ethlambda | Mainnet genesis and 36 EthLib custody, sampling and error vectors |
| Prysm | Mainnet genesis, BeaconFuzz 78 and 91, bad offset, 16,384-validator block and epoch, validator custody |
| Teku | Mainnet genesis, issue 2345, 13 minimal fuzz cases, 101 cached SSZ records, 32 fork-choice timelines, Sepolia envelope, Fulu KZG column, custody and fork digests |
| Lodestar | Sepolia envelope, blob-schedule digests and validator custody |
| Ream | Two signed Sepolia blocks from slot 9,552,074, intermediate post-state, blob inclusion and proof |
| Lambda Ethereum Consensus | Blob storage round trip and rejection of its out-of-range network index |
| Nimbus | Capella bootstrap, 21 range updates, finality and optimistic updates |
| Lighthouse | Fulu and Gloas columns, commitments, proofs and bad-index controls |
| Erigon Caplin | Ten archived chain scenarios including the three legacy transitions below |

The Teku fuzz and Prysm BeaconFuzz adapters follow the upstream signature settings. Three Caplin Gloas transition fixtures use an older availability bit at slot 64. The runner first requires normal import to reject their state roots. A test-only replay sets that bit and checks the old post-state byte for byte. The production transition keeps the v1.7.3 rule. Counting these checks as ordinary current-spec successes would misrepresent compatibility.

See [results](RESULTS.md) for the separate differential comparisons against Lighthouse, Nimbus and Teku outputs, and [Orbit](ORBIT.md) for the authenticated C++ execution pair.
