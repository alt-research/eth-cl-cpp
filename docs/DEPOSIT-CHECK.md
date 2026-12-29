# Check an Orb validator deposit offline

`deposit-check` checks a validator deposit request against a signed Orb devnet 1 execution payload and the signed child block that selected it. A successful inclusion check also finds the exact deposit in the child's pending queue. This CLI only reads public data. It has no network, signing or transaction submission path.

## Public example

The slot 7814 payload contains one deposit request for 32,000,000,000 Gwei at contract index 9. Slot 7815 selects that payload and queues the deposit. Supply the Orb CL configuration and four captured SSZ files. The initial state is from slot 7813. The signed payload block and envelope are from 7814. The signed child is from 7815.

```sh
make -j4 build/deposit-check
d=build/public-columns-orb
config=../eth-cl-refs/orb-devnet-1/cl/config.yaml
build/deposit-check "$config" "$d/parent.ssz" "$d/envelope.ssz" "$d/child.ssz" \
  --block "$d/block.ssz" \
  --state-root 0xb5cfe4004ba15e82d70dfc06a8d1cce6fadc122947d69df63ee9dab680c1fe8d \
  --target-root 0x3a56102e4a343e70334cb113c0bebdc7e91371eca1727b33755a624862791fe9 \
  --deposit-index 9 --amount-gwei 32000000000
```

If starting at the verified post-state of block 7814, pass that state as the second positional argument, omit `--block` and set `--state-root` to `0x27f64a092a5e93381cc1cc14ff3059f38d3813e34f3c26bffaa34c6eb656d369`. Always obtain the initial state root and the child block root from a trusted source. The child must directly extend the payload block. Intervening missed slots are allowed.

## Choose a request

| Flag | Check |
| --- | --- |
| `--pubkey KEY` | The 40-byte public Izar validator key or its 48-byte deposit encoding with eight leading zero bytes |
| `--deposit-index N` | The deposit contract request index. Validator registry indices use a separate numbering system. |
| `--amount-gwei N` | Exact amount in Gwei |
| `--withdrawal ADDRESS` | Last 20 bytes of the request's withdrawal credentials |
| `--credentials ROOT` | All 32 bytes, including the prefix and sweep threshold |
| `--data-root ROOT` | SSZ root of the deposit data, including the signature field containing the Izar VRF root |
| `--absent` | Exactly one key or index is absent from the selected payload's deposit requests |

Use `0x` hex for bytes and canonical decimal for numbers. Select by key, contract index or both. All supplied assertions must match. If several requests share a key, supply the deposit index to disambiguate them. For an absence check use one selector alone, for example `--deposit-index 10 --absent` on the same fixture.

Success returns zero and prints one field per line, starting with `status included` or `status absent`. An error returns one and emits no evidence. The output includes the selected execution hash, beacon block roots and child state root. Inclusion also reports the queue slot and deposit data root.

## Scope

The checker verifies the network identity, the supplied state root, the optional signed payload block, the signed envelope, its execution requests commitment and the locally reconstructed execution hash. It replays the signed child and checks the trusted child root before reporting results. The [Izar parent payload rule](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/beacon-chain.md#modified-apply_parent_execution_payload) processes the parent requests at the child's slot. A skipped parent payload cannot support an inclusion or absence result. The [deposit rule](https://github.com/ethereum/consensus-specs/blob/f6c5571616b2e22b1975a7da6757a026f909c49b/specs/izar/beacon-chain.md#modified-process_deposit_request) ignores legacy keys.

This evidence covers one payload on the supplied branch. It establishes neither independent finality nor transaction execution. A queued request does not establish later activation, validator ownership or the registered withdrawal address for an existing validator receiving a top-up. Absence from one payload leaves other payloads unexamined.

## Regression tests

`make -j4 test-deposit-check` builds the checker and the companion `beacon` binary that derives the 7814 post-state. Set `DEPOSIT_CHECK_CAPTURE` and `DEPOSIT_CHECK_CONFIG` to override the paths in the example. [The test](../tests/deposit_check.py) independently decodes the request and calculates the deposit data root. It checks both starting states, positive and negative selectors, credential and amount mismatches, corrupted signatures and requests, malformed inputs and untrusted roots. All temporary outputs stay outside the capture.
