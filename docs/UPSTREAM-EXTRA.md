# Validator shuffling across four clients

[The offline adapter](../tests/upstream_extra.py) reads pinned client test inputs and runs them through the [C++ batch runner](../tests/upstream_extra.cpp). Each nonempty input exercises the production `Shuffle::apply` on a complete list and `Shuffle::at` at every position. The runner checks agreement between these two paths and verifies that every index appears exactly once.

## Reproduce

Use checkouts matching [the reference manifest](../tools/references.tsv). The adapter checks the SHA-256 of each input file before parsing it. A changed fixture, missing case, mismatched result length or incorrect permutation fails the run. No upstream language runtime, package installation, network or key material is used.

```sh
make -j4 test-upstream-extra UPSTREAM_EXTRA_REFS=../eth-cl-refs
```

To run the adapter separately after building `build/upstream-extra`, use `python3 -B tests/upstream_extra.py build/upstream-extra ../eth-cl-refs`.

## Coverage

| Source | Input | Observed result |
| --- | --- | ---: |
| [Erigon Caplin](https://github.com/erigontech/erigon/blob/017fe428379f516820e72f8b92bd13dee4929737/cl/utils/eth2shuffle/spec/tests.csv) | Nonempty 90-round CSV permutations of preordered validator lists | 210 matched |
| [Prysm](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/core/helpers/shuffle_test.go) | Both explicit outputs in `TestShuffleList_OK` | 2 matched |
| [Lodestar](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/bindings/test/shuffle.test.ts) | Nine elements with 32 rounds and the five-element zero-round identity | 2 matched |
| Erigon Caplin | Empty-list rows, exercised through `Step::shuffle_committees` with no active validators | 30 passed |
| [Lighthouse](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/consensus/swap_or_not_shuffle/src/shuffle_list.rs) | `reverse_matches_compute_shuffled_index` across 10 sizes, 2 round counts and 3 seeds | 60 passed |

The **214 nonempty vectors** contain 33,664 expected entries. Caplin and Prysm move input element `i` to position `permuted(i)`. The C++ committee routine reads position `permuted(i)` into output element `i`. To account for this direction, the adapter supplies their shuffled lists and requires the original order. Lodestar supplies the same direction as the C++ routine. Its zero-round input checks the identity case.

The 30 empty rows exercise the caller's bypass for zero active validators. They have no permutation indices. The Lighthouse matrix compares two C++ paths over 17,040 positions using the upstream sizes, rounds and seeds. It supplies no independent output file. The matrix includes sizes around 256 and 1,024. These counts are separate from the [consensus release and client inventory](CONFORMANCE.md).

The adapter extracts fixed data and test parameters from the pinned CSV, Go, TypeScript and Rust files. It does not run native upstream test processes, randomized tests, language binding checks or benchmarks. Updating an upstream revision requires reviewing the extracted cases, digest and counts together.
