# Single-key devnet signing journal

`cl::LeafJournal` records a post-quantum attestation reservation before the caller can use the leaf. It consumes the public records in a dedicated validator data directory. It never opens a password, keystore, signing cache or secret seed. No Rust runtime is required.

## Initial conditions

Use one newly provisioned devnet key with its original matching Rattle data directory. The directory must contain an existing regular `lock`, `signed.journal` with an empty EIP-3076 version 5 history and `leaves.journal` with one known key at count zero. The constructor takes the genesis validators root and the 40-byte public key. It refuses foreign identities, imported activity without a matching receipt, multiple keys, additional frames, missing records and an unfinished write. It never initializes an absent counter.

The implementation targets [Rattle 32df904](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05) and its `crates/validator_core/src/{frames,journal,leaves}.rs`, `bin/validator/src/{counter,keeper}.rs` and `crates/keystore/src/post_quantum.rs`. These formats are specific to that implementation.

## Reservation and recovery

Hold the journal for the full signing session. An exclusive advisory lock on Rattle's `lock` file excludes other cooperating programs. The journal serializes callers and rejects use by a forked child. `reserve(source_epoch, target_epoch)` enforces a nondecreasing source, a strictly increasing target and a source no later than the target. The zero-based leaf number stays below both the key capacity and the devnet limit of 1,048,576. Once returned, the leaf and target are spent, even if a subsequent signing or publication attempt fails.

The [offline PTC test](PTC.md) uses `reserve_ptc(slot)` on the same journal. A validator can occupy several seats in one payload timeliness committee. A single vote covers all its seats. The slot must increase strictly, including after a failed signing attempt. Beacon attesters and PTC members share the lock, leaf counter and capacity limit. Each duty keeps its own voting history.

An attester reservation replaces the following three files in order. A PTC reservation skips the first file because a payload vote carries no EIP-3076 attestation epochs. Each replacement uses an exclusive temporary file, file sync, rename and directory sync.

1. `signed.journal` stores the highest vote in the Rattle snapshot format. The key is left-padded to 48 bytes. Omitting the EIP-3076 signing root prevents approval of any repeat target.
2. `leaves.journal` advances the durable high-water mark by one leaf.
3. `attester.receipt` binds the voting history to the hashes of the two files. The reader reconstructs and checks their exact canonical contents, including frame marks and checksums.

The C++ receipt remains byte-for-byte version 1 for attester-only use. It starts with `eth-cl-cpp votes 1` and a newline, followed by source and target epochs. The first PTC reservation changes the header to `eth-cl-cpp votes 2` and a newline and adds the PTC reservation count and highest PTC slot after the epochs. All four numbers are little-endian unsigned 64-bit integers. Both versions end with the SHA-256 hashes of `signed.journal` and `leaves.journal`, then a SHA-256 checksum of the entire preceding receipt. In version 2 the difference between the leaf count and the PTC count gives the number of beacon attestations. With no beacon attestations both epochs must be zero and the EIP-3076 history stays empty.

**An older C++ binary refuses a version 2 receipt.** The two Rattle file formats remain unchanged. The PTC slot history is local to the C++ receipt. Moving to another signer would lose that additional check.

An interrupted update may make the directory unusable. Mismatched files or an I/O failure prevent further reservations. Never delete a receipt, discard a pending write, reset a counter or restore an old snapshot to make it pass. Stop signing and reconcile against an authoritative independent record of all reservations. If the history cannot be established, retire that key. Rattle understands the two updated safety files. If another signer advances them, the C++ receipt no longer matches and this implementation will refuse to resume.

## Limits and checks

This component protects one key’s beacon attestation and PTC reservations on a trusted local filesystem that honors locks, atomic rename and durable sync. It cannot coordinate copied directories or detect a coordinated rollback of all files. Checksums detect accidental damage. A writer with full filesystem access can replace the entire history. There is no proposer journal or distributed signing protocol. Keep this experimental component away from production validator keys.

`make test-journal` runs independent Python encodings against a C++ driver in a temporary directory, with synthetic public identities only. It checks exact persisted bytes, parallel callers, lock contention, restarts, fork inheritance, conflicting votes, corrupt or rolled-back files, unfinished writes and exhaustion. `make test-ptc-sign` additionally checks shared leaf allocation through a failed synthetic PTC signature and a restart.
