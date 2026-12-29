# Authenticated Engine blob and cell lookup

`cl::BlobPool` in `include/cl/get_blobs.hpp` opens one read-only Engine API
session using the node's HTTP, JWT and JSON-RPC checks. Reuse it serially.
It calls `engine_exchangeCapabilities` once and advertises only
`engine_getBlobsV1` through `engine_getBlobsV4`. Each call has a one-second
timeout. This session never changes fork choice, submits a transaction or
imports a payload.

Supply a verified beacon block and the block message root from a checked
transition. The caller controls lookup timing and which columns it needs.
For a Gloas or later block, the following example requests the even-numbered
columns, then attempts recovery only if 64 complete columns are available.

```cpp
cl::BlobPool pool(options);
std::array<cl::u64, 64> wanted;
for (cl::usize i = 0; i < wanted.size(); ++i)
    wanted[i] = 2 * i;
auto hits = pool.columns(spec, block, verified_root, kzg, wanted);
if (hits.complete.size() >= 64) {
    auto recovered = cl::recover_columns(spec, block, verified_root, hits.complete, kzg);
    // recovered.blobs and recovered.columns are bound to the checked block.
}
```

Include `cl/recover_columns.hpp` for recovery. `hits.complete` contains only
fully populated, verified sidecars. `hits.partial` maps each partially
populated index to its cell bitmap, cells and proofs. These belong to
`hits.group`, which identifies the slot and block root. `hits.missing`
lists requested indices with no cells. An empty block produces no columns.
The caller must apply normal timing, gossip, custody and duplicate checks
before any import or publication.

## Version selection and misses

`pool.get(spec, slot, commitments, kzg, indices, method)` exposes the raw
lookup order, including duplicate commitments and null rows. Use commitments
from an authenticated block. `BlobMethod::Auto` follows the rules below.

| Fork and request | Preferred method | Response |
| --- | --- | --- |
| Deneb or Electra | [Cancun V1](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/cancun.md#engine_getblobsv1) | Full blob and a single KZG proof, or a null row |
| Fulu | [Osaka V2](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/osaka.md#engine_getblobsv2) | All full blobs and 128 proofs per blob, or top-level null |
| Gloas or later, whole blobs | [Osaka V3](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/osaka.md#engine_getblobsv3) | Full blobs and 128 proofs with null rows for missing blobs |
| Gloas or later, selected cells | [Amsterdam V4](https://github.com/ethereum/execution-apis/blob/074c220c6a19b89f5c75642c23a44e036c35a60c/src/engine/amsterdam.md#engine_getblobsv4) | Requested cells and proofs, including null rows and paired null cells |

For V4 the client sorts the requested indices, rejects duplicates and packs
a 16-byte bitmap, low bit first within each byte. Responses use `blob_cells`
and `proofs` in increasing index order. Empty index input selects all 128
cells. V4 returns cells only, so the raw row's blob buffer stays empty.

Automatic selection uses advertised capabilities. Fulu can use V3 if V2 is
absent. Gloas and later can use V3 or V2 for selected cells if V4 is absent,
or V4 for all cells if neither full-blob method is available. For V2 and V3
the lower-level `get` verifies and returns every cell. `columns` filters the
output to the requested indices. An explicit `BlobMethod` must be supported
by the fork and Engine. Errors and null results never trigger a silent retry
with another version.

A top-level null marks `unavailable` and leaves all rows absent. V2 uses
this for any miss. V3 and V4 use it for general unavailability. A correctly
sized array of null rows on V3 or V4 represents positional misses and leaves
`unavailable` false. Neither case establishes that a block is invalid.

## Verification and limits

The client derives versioned hashes from the supplied commitments. It checks
the active per-block limit and caps lookups at 128 hashes. Each V4 RPC is
limited to 8,192 cell/proof pairs to stay within the HTTP client's 64 MiB
response limit. If one batch returns top-level null, the entire lookup is
unavailable. The client checks exact byte widths, row counts and proof counts.
It verifies V1 blob proofs, recomputes V2/V3 commitments and cells, and
verifies every returned cell proof against its requested index and commitment,
including hits in incomplete columns. A malformed reply or failed proof
throws before any results are returned.

## Offline test

```sh
make -j4 build/get-blobs-test
python3 -B tests/get_blobs.py build/get-blobs-test build/eth-cpp-orb-local \
  --fixture ../eth-c++/tests/blob.json --setup .deps/c-kzg/src/trusted_setup.txt
```

The test launches two disposable loopback `eth-cpp` databases on chain 31337.
The Cancun and Bogota instances receive the respective wire formats of the
same [pre-signed public fixture](BUILD-PAYLOAD.md#blob-fixture). The real
execution clients serve all four APIs. The test checks duplicate and missing
hashes, compares 128 proofs and cell digests, and recovers the original blob
from 64 even-numbered V4 columns. The block association is a synthetic beacon
fixture. Both execution heads remain at genesis.

The tested execution binary had SHA-256
`98c42fb38c8ce8416e29dcbc67bdbd5bd32924e92a48abb11d8d71c40f954783`. It
returned every selected cell for a known blob, consistent with the
[eth-cpp lookup code](https://github.com/jiayaoqijia/eth-cpp/blob/99888f35899b74e0a03ba9ac57ea68c585d67fb7/src/blobs.cpp#L430).
A separate loopback mock uses
real cells and proofs to exercise per-cell omissions, bad pairings, altered
data, malformed responses, RPC errors, capability selection and split requests.
No live node, wallet or validator signer is required.
