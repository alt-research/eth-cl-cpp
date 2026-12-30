# Observe public Orb attester duties

[orb-observe.py](../tools/orb-observe.py) follows a public Orb devnet 1 validator. It runs the C++ `orb-validator schedule` command and the [inclusion capture driver](../tools/orb-inclusion.py). It makes no submissions and accepts no validator directory, signing key or journal.

```sh
make build/orb-validator build/inclusion
python3 -B tools/orb-observe.py --build build --config "$config" \
    --index "$index" --pubkey "$public_izar_key" --out build/public-observer --once
```

Use the pinned Orb configuration, a public validator index and its 40-byte hex public key prefixed by `0x`. Choose a dedicated empty directory or resume the same directory with the same identity. Add `--slot N` to queue a previous duty. Omit `--once` to continue monitoring. One pass can leave a slot pending, especially for older duties. The output is one JSON line per successful poll.

The observer checks the current and next epoch assignments. A changed prediction marks the old assignment `superseded`. The latest full schedule and the history indexed by decimal duty slot are saved atomically in `OUT/observer.json`. Keep the directory intact between runs. It also holds temporary public checkpoint states while finality is pending. Saved results include the checked roots and C++ output. To keep the full SSZ evidence independently, use the [standalone inclusion commands](ORB-VALIDATOR.md#verify-inclusion-without-a-key).

| Status | Evidence |
| --- | --- |
| `pending` | Scheduled or requested. A missing response or an unmatched prefix leaves the result unresolved. |
| `included_preliminary` | C++ verified a same-slot vote on the observed branch. A reorganization may replace it. |
| `included_finalized` | A fresh C++ replay verified inclusion on the finalized branch. |
| `absent_finalized` | C++ checked the assigned validator, every linked signed block through the end of the following epoch and all eligible heads. It found no included vote on that branch. |

Early checks run in the first 16 child slots. Before a final result the observer selects a tip from the public finalized header, following parent roots for older duties, and compares the replay tip with that selection. It requires finalized, canonical, nonoptimistic endpoint headers. A complete audit can start up to 32 slots earlier when a block or state is missing. If there is no available signed descendant covering the window within 64 slots of the duty, the outcome stays unresolved. An HTTP error, an inconsistent branch or an invalid signature cannot establish absence. A failed one-shot poll exits nonzero. Continuous mode retries transient errors after 30 to 120 seconds.

Each poll runs at most one inclusion replay. Older finalized lookups resume after at most 16 header reads per pass. The observer checks up to three candidate window anchors per pass. A replay downloads at most 96 signed blocks. Timing follows the 12-second Orb clock, waking near duties and the next epoch boundary. With no assignments it can sleep up to one epoch.

The public service supplies canonicality and finality. The verifier assumes execution validity and data availability. Results concern an on-chain vote for this public validator and slot. They cannot establish who submitted it, whether a local process signed, or whether the validator earned a reward.

Run `python3 -B tests/orb_observe.py` for offline tests using synthetic HTTP and C++ replies with the real Python capture driver. The [signed inclusion suite](../tests/inclusion.py) separately exercises the C++ verifier.
