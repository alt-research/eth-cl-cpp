// SPDX-License-Identifier: GPL-3.0-only
#include "cl/build_payload.hpp"
#include "cl/execution.hpp"
#include <charconv>

namespace cl {
namespace {
using Json = nlohmann::json;
std::string_view digits(const Json &value, usize limit) {
    auto &text = value.get_ref<const std::string &>();
    ensure(text.starts_with("0x") && text.size() > 2 && text.size() - 2 <= limit &&
               (text.size() == 3 || text[2] != '0'),
           "invalid payload quantity");
    return std::string_view(text).substr(2);
}
u64 number(const Json &value) {
    auto raw = digits(value, 16);
    u64 n = 0;
    auto result = std::from_chars(raw.begin(), raw.end(), n, 16);
    ensure(result.ec == std::errc{} && result.ptr == raw.end(), "bad payload number");
    return n;
}
Root uint256(const Json &value) {
    auto raw = digits(value, 64);
    auto bytes = unhex(std::string(raw.size() % 2, '0') + std::string(raw));
    Root out{};
    std::reverse_copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}
Buffer data(const Json &value, u64 limit) {
    auto &raw = value.get_ref<const std::string &>();
    ensure(raw.starts_with("0x") && (raw.size() - 2) / 2 <= limit, "invalid payload data");
    return unhex(raw);
}
template <usize N> Bytes<N> fixed(const Json &value) {
    auto raw = data(value, N);
    ensure(raw.size() == N, "wrong payload field length");
    Bytes<N> out;
    std::copy(raw.begin(), raw.end(), out.begin());
    return out;
}
ExecutionPayload decode_payload(const Spec &s, const Json &j) {
    ExecutionPayload p;
    p.parent_hash = fixed<32>(j.at("parentHash"));
    p.fee_recipient = fixed<20>(j.at("feeRecipient"));
    p.state_root = fixed<32>(j.at("stateRoot"));
    p.receipts_root = fixed<32>(j.at("receiptsRoot"));
    p.logs_bloom = fixed<256>(j.at("logsBloom"));
    p.prev_randao = fixed<32>(j.at("prevRandao"));
    p.block_number = number(j.at("blockNumber"));
    p.gas_limit = number(j.at("gasLimit"));
    p.gas_used = number(j.at("gasUsed"));
    p.timestamp = number(j.at("timestamp"));
    p.extra_data = data(j.at("extraData"), s.max_extra_data_bytes);
    p.base_fee_per_gas = uint256(j.at("baseFeePerGas"));
    p.block_hash = fixed<32>(j.at("blockHash"));
    auto &txs = j.at("transactions");
    ensure(txs.is_array() && txs.size() <= s.max_transactions_per_payload, "invalid transactions");
    for (auto &tx : txs)
        p.transactions.push_back(data(tx, s.max_bytes_per_transaction));
    ensure(has_whole_transactions(p), "empty payload transaction");
    auto &withdrawals = j.at("withdrawals");
    ensure(withdrawals.is_array() && withdrawals.size() <= s.max_withdrawals_per_payload,
           "invalid withdrawals");
    for (auto &w : withdrawals)
        p.withdrawals.push_back({number(w.at("index")), number(w.at("validatorIndex")),
                                 fixed<20>(w.at("address")), number(w.at("amount"))});
    p.blob_gas_used = number(j.at("blobGasUsed"));
    p.excess_blob_gas = number(j.at("excessBlobGas"));
    p.block_access_list = data(j.at("blockAccessList"), s.max_payload_size);
    p.slot_number = number(j.at("slotNumber"));
    ensure(!p.block_access_list.empty() && p.gas_used <= p.gas_limit, "invalid built execution fields");
    return p;
}
ExecutionRequests requests(const Spec &s, const Json &list) {
    ExecutionRequests out;
    const bool orb2 = s.has(Fork::Izar) && s.orb_devnet_2;
    ensure(list.is_array() && list.size() <= (orb2 ? 9 : 7), "bad execution request list");
    int last = -1;
    for (auto &item : list) {
        auto raw = data(item, s.max_payload_size);
        ensure(raw.size() > 1 && raw[0] > last, "empty or unordered execution requests");
        last = raw[0];
        auto assign = [&](auto &field) {
            field = decode<std::remove_cvref_t<decltype(field)>>(s, View(raw).subspan(1));
        };
        switch (last) {
        case 0:
            assign(out.deposits);
            break;
        case 1:
            assign(out.withdrawals);
            break;
        case 2:
            assign(out.consolidations);
            break;
        case 3:
            assign(out.builder_deposits);
            break;
        case 4:
            assign(out.builder_exits);
            break;
        case 5:
            ensure(s.has(Fork::Heze), "unexpected PQ requests");
            assign(out.validator_pq_registrations);
            break;
        case 6:
            ensure(s.has(Fork::Heze), "unexpected PQ requests");
            assign(out.builder_pq_registrations);
            break;
        case 7:
            ensure(orb2, "unexpected validator deposits");
            assign(out.validator_deposits);
            break;
        case 8:
            ensure(orb2, "unexpected PQ builder deposits");
            assign(out.pq_builder_deposits);
            break;
        default:
            throw Invalid("unknown execution request type");
        }
    }
    return out;
}
void blobs(const Spec &s, const Json &bundle, BuiltPayload &out, const Kzg *kzg) {
    auto &data_list = bundle.at("blobs");
    auto &commitments = bundle.at("commitments");
    auto &proofs = bundle.at("proofs");
    auto &p = out.request.execution_payload;
    auto n = data_list.size();
    ensure(data_list.is_array() && commitments.is_array() && proofs.is_array() &&
               n <= s.max_blobs(p.slot_number / s.slots_per_epoch) && commitments.size() == n &&
               proofs.size() == n * s.cells_per_ext_blob && p.blob_gas_used == n * 131072,
           "invalid blob bundle dimensions");
    for (usize i = 0; i < n; ++i) {
        ensure(kzg, "a blob payload requires a KZG setup");
        auto &raw = out.blobs.emplace_back(data(data_list.at(i), 131072));
        auto extended = kzg->extend_blob(raw);
        ensure(extended.commitment == fixed<48>(commitments.at(i)) &&
                   extended.proofs.size() == s.cells_per_ext_blob,
               "built blob commitment mismatch");
        for (auto &proof : extended.proofs) {
            ensure(proof == fixed<48>(proofs.at(out.cell_proofs.size())), "built cell proof mismatch");
            out.cell_proofs.push_back(proof);
        }
        out.commitments.push_back(extended.commitment);
        out.request.versioned_hashes.push_back(versioned_hash(extended.commitment));
    }
}
} // namespace
BuiltPayload build_payload(const Options &opts, const Spec &s, const PayloadBuild &a, const Kzg *kzg) {
    ensure(opts.bogota_time && a.timestamp >= *opts.bogota_time && s.has(Fork::Gloas) &&
               s.slots_per_epoch && s.fork_at(a.slot / s.slots_per_epoch) == s.fork,
           "payload construction requires an active Bogota schedule");
    ensure(a.head != Root{} && a.parent_number < INT64_MAX && a.parent_gas_limit >= 5000 &&
               a.parent_gas_limit <= INT64_MAX && a.target_gas_limit >= 5000 &&
               a.target_gas_limit <= INT64_MAX && a.withdrawals.size() <= s.max_withdrawals_per_payload,
           "invalid proposal inputs");
    usize remaining = 8192;
    for (auto &tx : a.inclusion_list) {
        ensure(!tx.empty() && tx.size() <= remaining, "invalid inclusion list size");
        remaining -= tx.size();
    }
    auto session = build_detail::start(opts, s, a);
    auto &reply = session.result;
    BuiltPayload out{};
    out.block_value = uint256(reply.at("blockValue"));
    out.should_override_builder = reply.at("shouldOverrideBuilder").get<bool>();
    auto &req = out.request;
    req.parent_beacon_block_root = a.parent_beacon_root;
    req.execution_requests = requests(s, reply.at("executionRequests"));
    auto &p = req.execution_payload;
    p = decode_payload(s, reply.at("executionPayload"));
    auto delta = a.parent_gas_limit / 1024 - 1;
    auto gas_limit =
        std::clamp(a.target_gas_limit, a.parent_gas_limit - delta, a.parent_gas_limit + delta);
    ensure(p.timestamp == a.timestamp && p.slot_number == a.slot && p.parent_hash == a.head &&
               p.prev_randao == a.prev_randao && p.fee_recipient == a.fee_recipient &&
               p.withdrawals == a.withdrawals && p.block_number == a.parent_number + 1 &&
               p.gas_limit == gas_limit,
           "built payload differs from proposal attributes");
    blobs(s, reply.at("blobsBundle"), out, kzg);
    ensure(encode(s, req).size() <= s.max_payload_size, "built payload exceeds network limit");
    ensure(execution_hash(s, req) == p.block_hash, "built execution hash mismatch");
    session.submit(req);
    return out;
}
} // namespace cl
