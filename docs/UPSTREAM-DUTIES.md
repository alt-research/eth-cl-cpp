# Cross-client duty calculations

The [adapter](../tests/upstream_duties.py) reads six test source files from the [pinned clients](../tools/references.tsv). It checks their SHA-256 digests before extracting cases. The [C++ runner](../tests/upstream_duties.cpp) receives the state parameters and inputs and computes the results using the client’s transition code. The Python side checks the output and the number of responses.

```sh
make -j4 test-upstream-duties UPSTREAM_DUTIES_REFS=../eth-cl-refs
```

## Expected results

The adapter compares 27 rows with the pinned clients’ expected values.

| Source | Outputs |
| --- | --- |
| [Lodestar](https://github.com/ChainSafe/lodestar/blob/f11afa9f565b31ac42039bf17119d20b1973f711/src/state_transition/utils/committee_indices_test.zig) | Two proposer, two sync committee and five payload timeliness committee selections. Four of the latter are slots drawn from one epoch vector. |
| [Prysm](https://github.com/OffchainLabs/prysm/tree/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/core/helpers) | Six selections, five slot calculations, one Fulu lookahead and four committee or proposer assignments. |
| [Grandine](https://github.com/grandinetech/grandine/blob/22ffb10bd55688f8ccf75dbc4f19779a5bc39504/helper_functions/src/accessors.rs) | Active validator indices and a future Gloas lookahead projection. |

The runner also checks four invalid inputs. For upstream cases without a stored output, the Python adapter computes expected positions independently. It checks 51 Lodestar sync samples covering 1,632 positions, plus two eight-epoch [Lighthouse committee cache](https://github.com/sigp/lighthouse/blob/b31bb4ede94963a33392ab1925f530650dd70ea0/consensus/types/tests/committee_cache.rs) windows covering 640 positions.

One more check adapts a [Prysm proposer lookahead test](https://github.com/OffchainLabs/prysm/blob/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/core/gloas/proposer_lookahead_test.go). With uniform balances and a zero RANDAO mix, the slashed proposer must be absent from the next 32 slots. This tests the exclusion rule under those inputs.

These 85 checks run separately from the official vector counts and the SSZ inventory. They use the clients’ fixture data without running their native test frameworks.
