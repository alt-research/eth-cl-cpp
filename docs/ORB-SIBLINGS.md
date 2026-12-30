# Orb sibling blocks at slots 8114 and 8115

The public Orb devnet 1 Beacon API reported both [8114](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/8114) and [8115](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/8115) as canonical and finalized. Both headers also reported optimistic execution. Their signed blocks extend the same block at 8113. [Slot 8116](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/8116) extends 8114. The non-optimistic [8128 target](https://beacon.orb-devnet-1.ethpandaops.io/eth/v1/beacon/headers/8128) therefore excludes 8115. These flags describe one historical capture and may change if the provider repairs its index.

```text
8096 ... 8113 ── 8114 ── 8116 ... 8128
             └── 8115
```

[The regression](../tests/orbit_siblings.py) verifies the signed transition to 8115 separately, then serves the captured data over loopback with a fixed finalized target at 8128. Numeric follow receives all 32 candidates. It must omit the sibling and verify the remaining chain through the target. With `--by-root`, the follower requests 31 blocks in reverse ancestry order and replays them forward. The test checks each request, the resulting block and state roots, the checkpoint digest and every archive row. All successful runs publish 31 signed blocks and 32 signed envelopes including the recovered anchor envelope. Neither directory contains 8115.

Each mode must reject a missing 8114, the genuine signed 8115 returned for 8114, a wrong target block or state root and a one-slot gap limit. No rejected run may publish a range or a new checkpoint. The wrong-state case also checks preservation of a prior checkpoint. The substituted block is a sibling from a different slot. The capture contained no second signed block for slot 8114.

## Parallel ancestry requests

Use `beacon follow --by-root --prefetch-ancestry 4` to fetch the target by root while asking for earlier slots in parallel. The window includes the tip and accepts 1 through 8. The default of 1 fetches every block by root. Widths above 1 may send additional requests. Keep the default for servers without numeric lookups or with tight rate limits.

The follower accepts a hint only if its decoded slot and message root match the selected child's parent. A missing slot, sibling, malformed response or HTTP error causes an immediate request by the required root. A full window of consecutive misses turns off hints for the rest of that range. The ring holds at most one HTTP reply per worker, each capped at 64 MiB. The forward replay still checks each signature. A signature failure stops replay without another lookup. No speculative block is sent directly to the Engine.

In the captured branch, 8116 names 8114 as its parent. The numeric lookup at 8115 returns a real signed sibling. The follower discards that hint and fetches 8114 by its authenticated root. The 31 blocks consist of one tip, 29 matching hints and one fallback. The test also forces concurrent arrivals at widths 2, 3, 4 and 8, supplies malformed and unavailable hints, disables numeric lookups, alters a signature and checks that failed replay leaves prior data intact.

## Import both children into one store

The [fork-choice runner](BRANCH-REPLAY.md) also needs the signed anchor block at `blocks/8096.ssz`. The capture command below fetches it by root. With both children present, the test changes their receipt order and verifies the final branch. In the delayed schedule, 8115 is the only known child at its slot. The runner sees 8114 and its child 8116 in the following slot.

```sh
python3 -B tests/branch_siblings.py build/beacon-forks --cache build/peer-siblings \
  --anchor-block build/peer-siblings/blocks/8096.ssz
```

## Reproduce

With the cache populated, the test is offline by default.

```sh
python3 -B tests/orbit_siblings.py build/beacon --cache build/peer-siblings
```

For a fresh cache, supply the public Orb CL configuration as `config.yaml` and the verified slot 8096 SSZ checkpoint as `check-8096.ssz`. Both files have pinned digests. Add `--capture` once to fetch missing numeric headers 8097–8128 and signed blocks and envelopes by root, with at most two concurrent public GETs. The script checks the header roots and parent links before requesting binary data. Retain a copy of the completed cache if the historical orphan becomes unavailable. The test uses temporary outputs, no keys and no Engine endpoint. Its target comes from the captured public data. It checks consensus replay and local execution payload hashes without executing transactions or establishing independent network finality.

| Commitment | Value |
| --- | --- |
| Trusted 8096 state root | `0x7bf974f6328f78847a7b68bfd7c380e38caad53207590af64d98e025b6713526` |
| 8114 block root | `0x5fe70b34c6e8e9bc5f045b6f1fe3ecc1e188b5e8fbe1c8dea440e6d717eaeb7e` |
| 8115 block root | `0x149a106c7a94972cd602db921c9ec074c3f6534ab7a43fce2399df41dec3022d` |
| 8128 block root | `0xfdefaf57c78d09cc2e2f4775c67c3e35a0029f8f51ddde42a45c929ef7cfae28` |
| 8128 state root | `0x7e414b43741ff3b07ef63ef98216c552b5cab2c03a33f8255ff96878f5c5fdda` |
| Public 8128 SSZ SHA-256 | `308a20c6479605543ce0a308dc5ce62c2719c24639c02e60eee7dff6bd0ae0a6` |
