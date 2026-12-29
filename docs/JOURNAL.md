# Single-key devnet attestation journal

`cl::LeafJournal` records a post-quantum attestation reservation before the caller can use the leaf. It consumes the public records in a dedicated validator data directory. It never opens a password, keystore, signing cache or secret seed. No Rust runtime is required.

## Initial conditions

Use one newly provisioned devnet key with its original matching Rattle data directory. The directory must contain an existing regular `lock`, `signed.journal` with an empty EIP-3076 version 5 history and `leaves.journal` with one known key at count zero. The constructor takes the genesis validators root and the 40-byte public key. It refuses foreign identities, imported activity without a matching receipt, multiple keys, additional frames, missing records and an unfinished write. It never initializes an absent counter.

The implementation targets [Rattle 32df904](https://github.com/jiayaoqijia/eth-cl-rattle/tree/32df904beb911d11afec18de716c78ba67abca05) and its `crates/validator_core/src/{frames,journal,leaves}.rs`, `bin/validator/src/{counter,keeper}.rs` and `crates/keystore/src/post_quantum.rs`. These formats are specific to that implementation.

## Reservation and recovery

Hold the journal for the full signing session. An exclusive advisory lock on Rattle's `lock` file excludes other cooperating programs. The journal serializes callers and rejects use by a forked child. `reserve(source_epoch, target_epoch)` enforces a nondecreasing source, a strictly increasing target and a source no later than the target. The zero-based leaf number stays below both the key capacity and the devnet limit of 1,048,576. Once returned, the leaf and target are spent, even if a subsequent signing or publication attempt fails.

Each reservation replaces three files in order. Each replacement uses an exclusive temporary file, file sync, rename and directory sync.

1. `signed.journal` stores the highest vote in the Rattle snapshot format. The key is left-padded to 48 bytes. Omitting the EIP-3076 signing root prevents approval of any repeat target.
2. `leaves.journal` advances the durable high-water mark by one leaf.
3. `attester.receipt` binds the epochs to the hashes of the two files. The reader reconstructs and checks their exact canonical contents, including frame marks and checksums.

An interrupted update may make the directory unusable. Mismatched files or an I/O failure prevent further reservations. Never delete a receipt, discard a pending write, reset a counter or restore an old snapshot to make it pass. Stop signing and reconcile against an authoritative independent record of all reservations. If the history cannot be established, retire that key. Rattle understands the two updated safety files. If another signer advances them, the C++ receipt no longer matches and this implementation will refuse to resume.

## Limits and checks

This component protects one attestation stream on a trusted local filesystem that honors locks, atomic rename and durable sync. It cannot coordinate copied directories or detect a coordinated rollback of all files. Checksums detect accidental damage. A writer with full filesystem access can replace the entire history. There is no proposer journal or distributed signing protocol. Keep this experimental component away from production validator keys.

`make test-journal` runs independent Python encodings against a C++ driver in a temporary directory, with synthetic public identities only. It checks exact persisted bytes, parallel callers, lock contention, restarts, fork inheritance, conflicting votes, corrupt or rolled-back files, unfinished writes and exhaustion.
