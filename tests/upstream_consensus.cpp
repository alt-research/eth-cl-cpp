// SPDX-License-Identifier: GPL-3.0-only
// Offline test adapter. The Python reader supplies state inputs, never answers.
#include "cl/io.hpp"
#include "cl/transition.hpp"
#include <iostream>
#include <json.hpp>

namespace {
using namespace cl;
using Json = nlohmann::json;

Json churn(Step &step, const Json &row) {
    // These upstream helpers take a count or aggregate balance directly.
    // Supply that input at the same boundary, without a million dummy rows.
    const auto op = row.at("op");
    const auto &s = step.s;
    auto &st = step.state;
    step.cached_active =
        Active{.balance = row.value("balance", u64(0)), .count = row.value("count", u64(0))};
    if (op == "count")
        return step.churn_limit();
    if (op == "activation") {
        // Exercise the actual registry cap on a nonempty activation queue.
        Validator pending;
        pending.effective_balance = s.max_effective_balance;
        pending.activation_epoch = pending.exit_epoch = FAR_FUTURE;
        st.validators.replace(std::vector<Validator>(32, pending));
        step.process_registry_updates();
        const auto activated =
            std::count_if(st.validators.begin(), st.validators.end(),
                          [](const auto &v) { return v.activation_epoch != FAR_FUTURE; });
        ensure(activated < 32, "fixture exhausted its activation queue");
        return activated;
    }
    if (op == "balance")
        return step.balance_churn(s.churn_limit_quotient, s.min_per_epoch_churn_limit_electra);
    if (op == "activation_exit") {
        auto limit = step.activation_churn();
        ensure(limit == step.exit_churn(), "Electra activation and exit limits differ");
        return limit;
    }
    ensure(op == "queue", "unknown churn operation");
    st.earliest_consolidation_epoch = row.at("earliest").get<u64>();
    st.consolidation_balance_to_consume = row.at("left").get<u64>();
    auto epoch = step.queue_consolidation(row.at("amount").get<u64>());
    return Json::array({epoch, st.earliest_consolidation_epoch, st.consolidation_balance_to_consume});
}

Json pending_consolidations(Step &step, const Json &row) {
    auto &st = step.state;
    for (const auto &item : row.at("validators")) {
        Validator v;
        auto prefix = item.at("credentials").get<Bytes<2>>();
        std::copy(prefix.begin(), prefix.end(), v.withdrawal_credentials.begin());
        v.effective_balance = item.at("effective").get<u64>();
        v.withdrawable_epoch = item.at("withdrawable").get<u64>();
        v.slashed = item.at("slashed").get<bool>();
        st.validators.push_back(v);
    }
    st.balances.replace(row.at("balances").get<std::vector<u64>>());
    for (const auto &pair : row.at("pending"))
        st.pending_consolidations.push_back({pair[0].get<u64>(), pair[1].get<u64>()});
    auto before = st.validators.to_vec();
    step.process_pending_consolidations();
    ensure(before == st.validators.items(), "consolidation changed validator fields");
    auto pending = Json::array();
    for (const auto &c : st.pending_consolidations)
        pending.push_back({c.source_index, c.target_index});
    return Json::array({st.balances.items(), pending});
}

Json consolidation_request(Step &step, const Json &row) {
    auto &st = step.state;
    Validator source;
    source.pubkey[0] = row.at("source").get<u8>();
    source.withdrawal_credentials[0] = ETH1_WITHDRAWAL;
    source.withdrawal_credentials[12] = row.at("owner").get<u8>();
    source.effective_balance = row.at("effective").get<u64>();
    source.exit_epoch = source.withdrawable_epoch = FAR_FUTURE;
    auto balance = row.at("balance").get<u64>();
    st.validators.push_back(source);
    st.balances.push_back(balance);
    Validator target = source;
    target.pubkey[0] = row.at("target").get<u8>();
    target.withdrawal_credentials = {COMPOUNDING_WITHDRAWAL};
    if (target.pubkey != source.pubkey) {
        st.validators.push_back(target);
        st.balances.push_back(balance);
    }
    auto before = st.validators;
    step.process_consolidation_request({{row.at("address").get<u8>()}, source.pubkey, target.pubkey});
    ensure(before[0] == source, "consolidation changed a shared snapshot");
    const auto &v = st.validators[0];
    if (st.pending_deposits.empty() && st.pending_consolidations.empty())
        ensure(st.validators == before && st.balances[0] == balance &&
                   (st.balances.size() == 1 || st.balances[1] == balance) &&
                   !st.earliest_consolidation_epoch && !st.consolidation_balance_to_consume,
               "ignored request changed state");
    if (source.pubkey == target.pubkey) {
        ensure(st.pending_consolidations.empty(), "switch initiated a consolidation");
        if (st.pending_deposits.empty())
            return Json::array({0, nullptr});
        const auto &d = st.pending_deposits[0];
        ensure(d.withdrawal_credentials == v.withdrawal_credentials && d.pubkey == v.pubkey &&
                   st.balances[0] == step.s.min_activation_balance &&
                   add(d.amount, st.balances[0]) == balance,
               "inconsistent switched deposit");
        return Json::array({st.pending_deposits.size(), d.withdrawal_credentials[0]});
    }
    ensure(st.pending_deposits.empty(), "consolidation created a deposit");
    return Json::array({v.exit_epoch != FAR_FUTURE, subtract(v.withdrawable_epoch, v.exit_epoch),
                        st.pending_consolidations.size()});
}

Json withdrawals(Step &step, const Json &row) {
    auto &st = step.state;
    for (const auto &item : row.at("validators")) {
        auto balance = item.at("balance").get<u64>();
        Validator v;
        v.withdrawal_credentials[0] = item.at("prefix").get<u8>();
        v.effective_balance = item.at("effective").get<u64>();
        v.exit_epoch = item.at("exit").get<u64>();
        v.withdrawable_epoch = FAR_FUTURE;
        st.validators.push_back(v);
        st.balances.push_back(balance);
    }
    for (const auto &req : row.at("partials"))
        st.pending_partial_withdrawals.push_back(
            {req[0].get<u64>(), req[1].get<u64>(), step.current_epoch()});
    auto expected = step.expected_withdrawals();
    auto amounts = Json::array();
    for (const auto &w : expected.withdrawals)
        amounts.push_back(w.amount);
    step.apply_withdrawals(expected);
    return Json{{"amounts", amounts},
                {"partials", expected.partials},
                {"remaining", st.pending_partial_withdrawals.size()},
                {"next", st.next_withdrawal_index},
                {"count", st.validators.size()}};
}

Json sweep(Step &step, const Json &row) {
    auto &st = step.state;
    auto count = row.at("count").get<usize>();
    ensure(count && count <= 128, "unexpected sweep size");
    st.validators.replace(std::vector<Validator>(count));
    st.balances.replace(std::vector<u64>(count));
    st.next_withdrawal_validator_index = row.at("start").get<u64>();
    for (const auto &edit : row.at("edits")) {
        auto index = edit[0].get<usize>();
        Address address;
        address.fill(edit[1].get<u8>());
        st.validators.edit(index).withdrawal_credentials = credentials_for(ETH1_WITHDRAWAL, address);
        st.balances.set(index, edit[2].get<u64>());
        if (index == st.next_withdrawal_validator_index) {
            hash_tree_root(step.s, st.validators);
            hash_tree_root(step.s, st.balances);
        }
    }
    auto items = Json::array();
    for (const auto &w : step.withdrawals())
        items.push_back({w.validator_index, w.amount, hex(w.address)});
    return items;
}

Json builders(Step &step, const Json &row) {
    auto &st = step.state;
    Builder b;
    b.balance = row.at("balance").get<u64>();
    b.withdrawable_epoch = row.at("withdrawable").get<u64>();
    st.builders.push_back(b);
    auto amount = row.at("amount").get<u64>();
    if (row.contains("index")) {
        Expected bad;
        bad.push(row.at("index").get<u64>(), {}, amount);
        try {
            step.apply_withdrawals(bad);
        } catch (const Invalid &e) {
            return Json::array({e.what(), st.builders[0].balance});
        }
        throw std::runtime_error("invalid builder withdrawal accepted");
    }
    st.builder_pending_withdrawals.push_back({{}, amount, 0});
    auto expected = step.expected_withdrawals();
    auto amounts = Json::array();
    for (const auto &w : expected.withdrawals) {
        ensure(w.validator_index == BUILDER_INDEX_FLAG, "not builder zero");
        amounts.push_back(w.amount);
    }
    return Json::array({amounts, expected.builder_payments, expected.builders_seen});
}

Json run(const Json &row) {
    auto op = row.at("op");
    Spec s(row.value("minimal", false), parse_fork(row.value("fork", "electra")));
    if (op == "active" || op == "slashable") {
        Validator v;
        v.activation_epoch = row.at("activation").get<u64>();
        v.exit_epoch = row.value("exit", u64(0));
        v.withdrawable_epoch = row.value("withdrawable", u64(0));
        v.slashed = row.value("slashed", false);
        auto epoch = row.at("epoch").get<u64>();
        return op == "active" ? is_active(v, epoch) : is_slashable(v, epoch);
    }
    if (op == "maximum")
        return max_effective_balance(s, Root{row.at("prefix").get<u8>()});
    s.min_per_epoch_churn_limit_electra = row.value("minimum", s.min_per_epoch_churn_limit_electra);
    BeaconState st;
    Shared shared;
    Step step(s, st, shared);
    st.slot = step.start_of(row.value("epoch", u64(0)));
    if (op == "pending")
        return pending_consolidations(step, row);
    if (op == "request")
        return consolidation_request(step, row);
    if (op == "withdrawals")
        return withdrawals(step, row);
    if (op == "sweep")
        return sweep(step, row);
    if (op == "builders")
        return builders(step, row);
    return churn(step, row);
}
} // namespace

int main() {
    try {
        for (std::string line; std::getline(std::cin, line);) {
            try {
                std::cout << run(Json::parse(line)).dump() << '\n';
            } catch (const cl::Invalid &error) {
                std::cout << Json{{"invalid", error.what()}}.dump() << '\n';
            }
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
