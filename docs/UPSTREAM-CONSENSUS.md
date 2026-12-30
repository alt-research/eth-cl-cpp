# Cross-client validator and withdrawal tests

Run the offline suite with the [pinned client checkouts](../tools/references.tsv).

```sh
make -j2 test-upstream-consensus UPSTREAM_CONSENSUS_REFS=../eth-cl-refs
python3 -B tests/upstream_consensus.py --list-files
```

The second command prints the 18 paths relative to the references directory.
A partial mirror with those files suffices. The [fixture reader](../tests/upstream_consensus.py)
checks every SHA-256 digest before extracting test cases. It sends only the
inputs to the [C++ adapter](../tests/upstream_consensus.cpp), checks that all
59 requests are distinct and compares each ordered response with its expected
value. The suite runs C++ consensus code locally. It does not run the other
clients' test frameworks or add to the official spec vector counts.

## Direct comparisons

The 48 rows below each have an expected result in the pinned client tests.
An input with several asserted fields counts once.

| Client | Rows | Compared results |
| --- | ---: | --- |
| [Lodestar](https://github.com/ChainSafe/lodestar/tree/f11afa9f565b31ac42039bf17119d20b1973f711/src/state_transition) | 20 | Seven activation and seven slashability decisions, three maximum effective balances, two validator churn limits and one Gloas sweep. The sweep wraps across the registry boundary after a balance and credential change. Check both withdrawals in order, including validator indices, addresses and amounts. |
| [Prysm](https://github.com/OffchainLabs/prysm/tree/24cc458b58fcd0a5c054d9f7f0313974d06ec1f4/beacon-chain/core) | 16 | Five Electra churn limits, eight consolidation queue updates and three pending consolidation cases. Check the returned and stored epochs, unused capacity, balances and remaining requests. |
| [Teku](https://github.com/Consensys/teku/tree/92c457ef9cc8d7b69fe86fa72267c4504f981769/ethereum/spec/src/test/java/tech/pegasys/teku/spec/logic/versions) | 9 | One Capella excess withdrawal, six Electra partial withdrawal cases and two Gloas builder sweeps. Check processed requests separately from emitted amounts, including repeated requests, skipped exits and a pending payment consuming the builder's entire balance. |
| [Erigon](https://github.com/erigontech/erigon/tree/017fe428379f516820e72f8b92bd13dee4929737/cl/transition/impl/eth2) | 3 | Check the pending deposit after switching to compounding credentials, the withdrawal delay after a new consolidation exit, and rejection of an out-of-range Gloas builder index with the original balance intact. |

## Other checks and scope

* Four additional Lodestar inputs use helper-derived expectations. Python
  computes the Capella and Deneb activation limits and two Electra balance
  limits from pinned constants. C++ processes an eligible activation queue
  for the first two rows.
* Seven local controls check overflow, zero consolidation capacity, invalid
  target and partial withdrawal indices, two incorrect owner addresses and
  insufficient churn for a consolidation. Ignored requests must leave the
  validator balances and queues unchanged.
* The test adapter supplies the upstream count or total active balance at
  the C++ active-set cache boundary. It skips constructing large registries
  and does not test the computation of those totals. The Lodestar sweep
  compares the emitted withdrawals. C++ exposes no sampled-validator count.
* Teku's state builder uses random fields. The adapter fixes unused addresses
  and uses the same epoch for pending withdrawal eligibility and processing.
  It also checks the resulting queue and index when the Java test only asserts
  the number processed. The Erigon cases retain a registry snapshot during
  the request to check that earlier views remain stable.
