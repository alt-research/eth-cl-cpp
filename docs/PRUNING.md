# Dropping finalized fork-choice history

Call `ForkChoice::prune()` between complete store operations after finality advances. A successful call retains the finalized block and all known descendants in their original insertion order. It returns the number of entries removed. A zero result means the entry set did not change. Checkpoint cache eviction can still occur. After a nonzero result, reacquire every borrowed state and vote reference by root.

The algorithm follows the [pinned Rattle store](../tools/references.tsv) in `crates/fork_choice/src/prune.rs`. It computes a mapping from old indices to retained positions, checks all dependencies, then removes the prefix and closes any gaps in the deque. The next tally rebuilds scores. Detached votes keep a timestamp even at slot zero. They no longer carry weight, and an equally old vote cannot replace them. A separate record of removed proposals preserves conflicts with retained or later siblings at each relevant slot and proposer.

A pending verdict for the finalized block or the execution payload it builds on defers pruning. The inherited payload can be several ancestors back across empty ePBS branches. Pruning also waits when a required justification, newer unrealized checkpoint or live confirmation observation would be lost. Older observations superseded by finality can move to the finalized checkpoint. An obsolete confirmed block moves with its safe execution hash.

Before removing a validated ePBS predecessor, the store compares its execution hash and timestamp with the values inherited by the new anchor. These values let the store recognize that predecessor as the Engine's latest valid hash even across a sequence of empty branches. A fresh checkpoint without a known predecessor timestamp cannot make this inference.

This is an in-memory operation. Each retained entry owns a snapshot. Snapshots can share unchanged validator rows until the first write. If a mutable reference was issued or a vector came from outside the registry, copying the registry duplicates those rows so the reference cannot change a sibling. Each snapshot keeps its own Merkle cache. There is no hard memory bound during stalled finality, on a large set of recent branches or while prerequisites for pruning are missing. Other stores, including the historical archive, are independent.

Gossip and fork choice each keep one slot of committee indices. Gossip evaluates duties on the current head. Fork choice verifies an individual vote against its target checkpoint. Each entry is keyed by block root, committee decision root, state slot, vote slot, epoch and fork. The indices are owned values and hold no references to pruned entries.

Through Heze, the store also keeps one table of validator indices for
the next direct child. It contains integers and a scan position, with
no references into snapshots. Pruning can leave the table intact.
A parent mismatch discards it before use. A failed transition drops
the borrowed table, so a retry can rebuild it from the parent state.

## Reproduce the checks

```sh
make -j6 test-prune PRUNE_VECTORS=../eth-cl-refs/vectors/tests PRUNE_ORB=../eth-cl-refs/orb-devnet-1
```

* `build/branches --prune TESTS` runs two official minimal timelines for each of Fulu, Gloas and Izar. The cases cover a missed boundary and confirmation across epochs. After the expected outcomes pass, a copy of each store is pruned and compared with the original. Additional probes cover unresolved execution, vote replacement, proposer conflicts, confirmation and repeated calls. These probes add no new upstream cases.
* `build/prune-test CACHE` replays [Orb devnet 1](ORBIT.md) twice through slot 192. It checks the signed history, execution hash chain, selected heads, weights, leaves, unsigned attestation data, confirmation, vote records and state commitments. It assumes data availability and supplies a scripted VALID verdict after checking each payload hash. It runs without a signer or execution client.

Both passes processed 177 blocks and 176 envelopes, skipped the bid at slot 133 and finalized epoch 4 at slot 128. The reference kept 178 entries including genesis. Pruning three times removed 118 entries, peaked at 119 before compaction and ended with 60. Both runs matched the pinned terminal block and state roots and the SHA-256 digest of the encoded state.

## Peak memory

On an M3 Pro, [four alternating pairs](results/pruning-orb-arm64.jsonl) measured a median peak resident set of 1,823,383,552 bytes with the full history and 1,286,987,776 bytes with pruning. That was a **29.4% reduction** for this 192-slot capture. All eight fresh processes used the same executable and three threads. Peak measurements include decoding and verification. Actual savings depend on the live branch set, finality and OS memory management.

```sh
/usr/bin/time -lp build/prune-test "$cache" --reference
/usr/bin/time -lp build/prune-test "$cache" --pruned
```

These macOS commands select separate runs for measuring peak memory. Use the default two-pass command above for differential checks.
