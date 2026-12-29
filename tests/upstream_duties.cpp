// SPDX-License-Identifier: GPL-3.0-only
// Test-only batch interface to the consensus duty calculations. The adapter
// supplies public data fields, never a signature, private key or expected index.
#include "cl/io.hpp"
#include "cl/transition.hpp"
#include <iostream>
#include <json.hpp>

namespace {
using namespace cl;
using Json = nlohmann::json;
using Indices = std::vector<u64>;

Json sample(const Json &row) {
    const auto mode = row.at("mode").get<std::string>();
    const bool proposer = mode == "proposer", ptc = mode == "ptc";
    ensure(proposer || ptc || mode == "sync", "invalid sampling mode");
    Spec spec(false, ptc ? Fork::Gloas : row.at("electra").get<bool>() ? Fork::Electra : Fork::Phase0);
    spec.shuffle_round_count = row.at("rounds").get<u64>();
    const auto size = row.at("size").get<u64>();
    const auto balances = row.at("balances").get<Indices>();
    const auto candidates = row.at("candidates").get<Indices>();
    auto seed = chunk(unhex(row.at("seed").get<std::string>()));
    ensure(spec.shuffle_round_count <= 256 && size && size <= 512 && (!proposer || size == 1) &&
               balances.size() <= 16384 && candidates.size() <= balances.size(),
           "invalid selection parameters");
    BeaconState state;
    for (auto balance : balances) {
        Validator v;
        v.effective_balance = balance;
        state.validators.push_back(v);
    }
    Shared shared;
    Step step(spec, state, shared);
    if (row.contains("slot"))
        seed = step.slot_seed(seed, row.at("slot").get<u64>());
    try {
        if (proposer)
            return Indices{step.select_one(candidates, seed)};
        return step.select(candidates, seed, size, !ptc);
    } catch (const Invalid &e) {
        return Json{{"error", e.what()}};
    }
}

// Build only the state fields read by the specific duty helper under test.
Json duties(const Json &row) {
    const auto mode = row.at("mode").get<std::string>();
    if (mode == "sync" || mode == "ptc" || mode == "proposer")
        return sample(row);
    const auto fork = mode == "lookahead" ? Fork::Fulu : mode == "slash" ? Fork::Gloas : Fork::Phase0;
    Spec spec(row.value("minimal", false), fork);
    BeaconState state;
    state.slot = row.at("slot").get<u64>();
    Shared shared;
    Step step(spec, state, shared);
    if (mode == "lookahead") {
        state.proposer_lookahead.replace(row.at("entries").get<Indices>());
        ensure(state.proposer_lookahead.size() == 2 * spec.slots_per_epoch, "wrong lookahead length");
        if (row.contains("gloas"))
            step.s.epochs[usize(Fork::Gloas)] = row.at("gloas").get<u64>();
        auto results = Json::array();
        for (auto slot : row.at("slots").get<Indices>()) {
            auto proposer = step.proposer_at(slot);
            if (!row.contains("gloas") ||
                (slot > state.slot && step.s.fork_at(step.epoch_of(slot)) >= Fork::Gloas))
                results.push_back({slot, proposer});
        }
        return results;
    }

    const auto count = row.at("count").get<u64>();
    ensure(count > 0 && count <= 16384 && state.slot <= 4096, "invalid state size");
    std::vector<Validator> validators(count);
    for (usize i = 0; i < validators.size(); ++i) {
        auto &v = validators[i];
        v.exit_epoch = row.contains("exit") ? row.at("exit").at(i).get<u64>() : FAR_FUTURE;
        if (i >= count / 2)
            v.activation_epoch = row.value("activation", u64{0});
        v.effective_balance = row.value("balance", u64{0});
    }
    state.validators.replace(std::move(validators));
    if (mode == "active")
        return step.active_indices(step.current_epoch());

    state.block_roots.replace(std::vector<Root>(spec.slots_per_historical_root));
    std::vector<Root> mixes(spec.epochs_per_historical_vector);
    if (mode == "cache") {
        // Lighthouse's Hash256::from_low_u64_be(i).
        for (usize i = 0; i < mixes.size(); ++i)
            for (usize b = 0; b < 8; ++b)
                mixes[i][31 - b] = u8(u64(i) >> (8 * b));
    }
    state.randao_mixes.replace(std::move(mixes));
    if (mode == "slot")
        return step.proposer_at(state.slot);
    if (mode == "assign") {
        const auto at = row.at("at").get<u64>(), member = row.at("member").get<u64>();
        const auto epoch = step.epoch_of(at);
        auto committee = step.committee(at, row.at("index").get<u64>());
        ensure(std::ranges::find(committee, member) != committee.end(), "missing committee member");
        auto proposers = step.find_proposers(epoch);
        auto first = std::ranges::find(proposers, member);
        u64 slot = first == proposers.end() ? 0 : step.start_of(epoch) + (first - proposers.begin());
        return Json{{"committee", committee}, {"proposal", slot}};
    }
    if (mode == "slash") {
        // Prysm EIP-8045 regression. Pick an actual baseline proposer, then
        // recompute the last lookahead epoch with that validator slashed.
        const auto width = spec.slots_per_epoch;
        state.proposer_lookahead.replace(Indices(width * 2));
        auto baseline = state;
        Shared original;
        Step(spec, baseline, original).process_proposer_lookahead();
        const auto target = baseline.proposer_lookahead.at(width);
        state.validators.edit(target).slashed = true;
        step.process_proposer_lookahead();
        return Json{{"target", target}, {"schedule", state.proposer_lookahead.items()}};
    }
    ensure(mode == "cache", "unknown duty operation");
    auto results = Json::array();
    for (u64 epoch = 0; epoch <= step.current_epoch() + 1; ++epoch) {
        const auto &group = step.committees(epoch);
        ensure(group.per_slot == 1, "unexpected committee count");
        Indices flattened;
        for (u64 i = 0; i < spec.slots_per_epoch; ++i) {
            auto slot = step.start_of(epoch) + i;
            auto members = step.committee(slot, 0);
            ensure(members == step.slot_committee(slot), "disagreeing slot and committee assignments");
            flattened.insert(flattened.end(), members.begin(), members.end());
        }
        ensure(flattened == group.members, "wrong cache position");
        results.push_back(flattened);
    }
    try {
        (void)step.committees(step.current_epoch() + 2);
    } catch (const Invalid &e) {
        ensure(std::string_view(e.what()) == "unknown committee epoch", "wrong committee rejection");
        return results;
    }
    throw Invalid("accepted a committee two epochs ahead");
}
} // namespace

int main() try {
    std::string line;
    unsigned count = 0;
    while (std::getline(std::cin, line)) {
        cl::ensure(++count <= 256 && line.size() <= (1u << 20), "invalid duty batch size");
        std::cout << duties(Json::parse(line)).dump() << '\n';
    }
    cl::ensure(count && std::cin.eof() && std::cout.good(), "incomplete duty batch");
    return 0;
} catch (const std::exception &e) {
    std::cerr << "upstream-duties: " << e.what() << '\n';
    return 1;
}
