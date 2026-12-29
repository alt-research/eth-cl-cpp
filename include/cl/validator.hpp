// SPDX-License-Identifier: GPL-3.0-only
// EIP-3076 and EIP-4881. Based on eth-cl-rattle. See NOTICE.
#pragma once
#include "transition.hpp"
#include <map>
namespace cl {
struct DepositSnapshot {
    std::vector<Root> finalized;
    Root deposit_root;
    u64 count;
    Root execution_hash;
    u64 height;
    bool operator==(const DepositSnapshot &) const = default;
};
// A prefix frontier needs one subtree per set bit of the count. The caller
// supplies a finalized prefix when taking a snapshot.
class DepositFrontier {
    std::array<Root, DEPOSIT_TREE_DEPTH> nodes{};
    u64 count_ = 0;

  public:
    DepositFrontier() = default;
    explicit DepositFrontier(const DepositSnapshot &);
    void append(const Root &);
    u64 count() const { return count_; }
    Root root() const;
    DepositSnapshot snapshot(const Root &, u64) const;
};
// Minimal interchange history for a single network. This object has no
// signing keys, persistence or concurrency control.
class SlashingHistory {
    struct Latest {
        u64 number = 0;
        std::optional<Root> signing_root;
        void merge(u64, const std::optional<Root> &);
        bool allows(u64, const Root &) const;
    };
    struct Record {
        Latest block, vote;
        u64 source = 0;
        bool has_block = false, has_vote = false;
    };
    std::map<Pubkey, Record> records;
    Root genesis;

  public:
    explicit SlashingHistory(const Root &root) : genesis(root) {}
    void import_json(std::string_view);
    std::string export_json() const;
    bool record_block(const Pubkey &, u64, const Root &);
    bool record_vote(const Pubkey &, u64, u64, const Root &);
};
} // namespace cl
