// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "node.hpp"
#include "kzg.hpp"
#include <json.hpp>

namespace cl {
// Unsigned proposal inputs for an explicitly chosen parent.
struct PayloadBuild {
    Root head{}, safe{}, finalized{}, parent_beacon_root{}, prev_randao{};
    Address fee_recipient{};
    u64 slot{}, timestamp{}, target_gas_limit{}, parent_gas_limit{}, parent_number{};
    Seq<Withdrawal, Shape::Withdrawals> withdrawals;
    std::vector<Buffer> inclusion_list;
};
struct BuiltPayload {
    NewPayloadRequest request;
    Root block_value{};
    bool should_override_builder{};
    std::vector<Buffer> blobs;
    std::vector<Pubkey> commitments, cell_proofs;
};
// Requires an explicit Bogota schedule. Validates the candidate locally
// before resubmitting it to the Engine. Does not select it as the EL head.
BuiltPayload build_payload(const Options &, const Spec &, const PayloadBuild &, const Kzg * = nullptr);

namespace build_detail {
struct Session {
    nlohmann::json result;
    std::function<void(const NewPayloadRequest &)> submit;
};
Session start(const Options &, const Spec &, const PayloadBuild &);
} // namespace build_detail
} // namespace cl
