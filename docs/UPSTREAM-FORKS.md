# Fork schedules, domains and light client proofs

Run the offline adapter from the project root with the client checkouts from
[the reference manifest](../tools/references.tsv).

```sh
make test-upstream-forks UPSTREAM_FORKS_REFS=../eth-cl-refs
python3 -B tests/upstream_forks.py --list-files
```

The [fixture reader](../tests/upstream_forks.py) verifies the SHA-256 of all
eight input files before extracting any tests. The list command prints just
their paths relative to the references directory. A partial mirror containing
those files suffices. The [native adapter](../tests/upstream_forks.cpp) reads
only the inputs. Python checks the inventory, distinct requests and exact
results of all 103 requests.

## Direct source comparisons

These 38 cases use expected results in the upstream sources. Each row in a
parameterized test counts once, even when it checks several fields.

| Client | Cases | Input and comparison |
| --- | ---: | --- |
| Ethrex | 4 | Read Sepolia fork versions and epochs from the captured Beacon spec. Compare C++ versions at epochs 0, 49, 50 and 353024 with the Rust light client tests. |
| Lodestar | 8 | Use the reversed two-entry blob schedule in the Zig tests. Compare both activation epoch and limits on five requests. Compare three literal domains for mainnet exit, attestation and deposit. |
| Grandine | 1 | Compare the Rust minimal attester domain with zero genesis root. |
| eth-cl-rattle | 25 | Check five Heze and Izar selections, 13 legacy or explicit slashing pause settings and seven blob and gas schedule cases. These include duplicate epochs and an excessive blob count. |

For the Rattle rejection cases the test checks agreement on rejection and
requires the corresponding C++ diagnostic. The clients use different wording.

## Independent checks

* Seven minimal SSZ layouts cover Altair through Gloas. C++ generates 26
  proofs of finalized roots, current and next sync committees, and from
  Capella onward the execution payload or Gloas bid parent hash. Each proof
  must verify against its native container root and reject an altered leaf.
  Python checks its generalized index against Ethrex's 11 constants and
  requires agreement with Lodestar on all 10 shared constants.
* Python computes 29 mainnet and 23 Sepolia digest cases from the pinned
  timelines at and around forks and blob schedule changes. C++ must also
  resolve each digest back to the expected fork. The Ethrex Sepolia spec
  omits the blob schedule, so the test uses the Electra baseline of nine
  blobs. This fixture cannot establish historical Sepolia blob limits.
* Five domains use version selections from the Grandine and Lodestar tests.
  Python derives the expected bytes independently for the two Grandine
  boundary epochs and three Gloas to Heze cases.

## Known difference

One additional request probes the reserved epoch `u64::MAX`. Ethrex's
Sepolia test selects Gloas. C++ treats that epoch as the exclusive upper
bound of the supported schedule and rejects it. The test requires both
behaviors and excludes this request from the matches. Epoch `u64::MAX - 1`
is covered in the digest checks. The adapter exercises the C++ library
without running upstream binaries or signing anything.
