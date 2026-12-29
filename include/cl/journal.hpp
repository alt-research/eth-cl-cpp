// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "io.hpp"
#include "types.hpp"
#include <memory>

namespace cl {
// Single-key devnet signer. Requires existing Rattle protection files.
// Keep the lock for the entire signing session. A returned index is spent
// even if signing or publication later fails. Never restore old backups.
class LeafJournal {
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    LeafJournal(const fs::path &data_dir, const Root &genesis, const PqPubkey &pubkey);
    ~LeafJournal();
    LeafJournal(const LeafJournal &) = delete;
    LeafJournal &operator=(const LeafJournal &) = delete;
    bool matches(const Root &genesis, const PqPubkey &pubkey) const;
    u64 reserve(u64 source_epoch, u64 target_epoch);
    // One vote per slot even when a validator occupies multiple seats.
    // The first PTC reservation upgrades the local receipt to version 2.
    u64 reserve_ptc(u64 slot);
};
} // namespace cl
