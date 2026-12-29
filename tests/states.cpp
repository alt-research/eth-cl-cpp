// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/transition.hpp"
#include "cl/sidecars.hpp"
#include <charconv>
#include <numeric>
namespace cl {
static u64 number(std::string_view input, std::string key = "", u64 fallback = 0) {
    auto start = key.empty() ? 0 : input.find(key + ":");
    if (start == input.npos)
        return fallback;
    auto p = input.find_first_of("0123456789", start + key.size());
    if (p == input.npos)
        throw std::runtime_error("invalid fixture number");
    u64 value;
    if (std::from_chars(input.data() + p, input.data() + input.size(), value).ec != std::errc{})
        throw std::runtime_error("fixture integer overflow");
    return value;
}
static void check_custody(const Spec &s, const std::string &meta, const std::string &name) {
    std::vector<u64> got;
    if (name == "get_custody_groups") {
        Root id{};
        auto pos = meta.find_first_of("0123456789", meta.find("node_id:"));
        ensure(pos != meta.npos, "missing node id");
        for (; pos < meta.size() && meta[pos] >= '0' && meta[pos] <= '9'; ++pos) {
            unsigned carry = meta[pos] - '0';
            for (auto &b : id) {
                carry += 10 * b;
                b = static_cast<u8>(carry);
                carry >>= 8;
            }
            ensure(!carry, "node id exceeds 256 bits");
        }
        got = custody_groups(s, id, number(meta, "custody_group_count", UINT64_MAX));
    } else
        got = custody_columns(s, number(meta, "custody_group", UINT64_MAX));
    auto pos = meta.find("result:");
    ensure(pos != meta.npos, "missing expected custody result");
    std::vector<u64> expected;
    while ((pos = meta.find_first_of("0123456789", pos)) != meta.npos) {
        expected.push_back(number(std::string_view(meta).substr(pos)));
        pos = meta.find_first_not_of("0123456789", pos);
    }
    ensure(got == expected, "custody assignment mismatch");
}
static void run_epoch(Step &step, const std::string &name) {
#define PART(k)                                                                                         \
    if (name == #k)                                                                                     \
    return step.process_##k()
    PART(attesting_set_update);
    PART(builder_pending_payments);
    PART(effective_balance_updates);
    PART(eth1_data_reset);
    PART(inactivity_updates);
    PART(justification_and_finalization);
    PART(participation_flag_updates);
    PART(participation_record_updates);
    PART(pending_consolidations);
    PART(pending_deposits);
    PART(proposer_lookahead);
    PART(ptc_window);
    PART(randao_mixes_reset);
    PART(registry_updates);
    PART(rewards_and_penalties);
    PART(slashings);
    PART(slashings_reset);
    PART(sync_committee_updates);
#undef PART
    if (name == "pending_deposits_churn")
        return step.process_pending_deposits();
    if (name == "historical_roots_update" || name == "historical_summaries_update")
        return step.process_historical_update();
    throw std::runtime_error("unknown epoch operation");
}
static std::function<void(Step &)> operation(const Spec &s, const fs::path &dir, const std::string &name,
                                             const std::string &meta) {
    auto raw = [&](std::string file) { return read_file(dir / (file + ".ssz_snappy")); };
#define OP(k, t, file, fn)                                                                              \
    if (name == #k)                                                                                     \
    return [value = decode<t>(s, raw(file))](Step &step) { step.process_##fn(value); }
#define SIMPLE(k, t) OP(k, t, name, k)
    SIMPLE(attester_slashing, AttesterSlashing);
    SIMPLE(proposer_slashing, ProposerSlashing);
    SIMPLE(deposit, Deposit);
    SIMPLE(sync_aggregate, SyncAggregate);
    SIMPLE(voluntary_exit, SignedVoluntaryExit);
    SIMPLE(deposit_request, DepositRequest);
    SIMPLE(withdrawal_request, WithdrawalRequest);
    SIMPLE(consolidation_request, ConsolidationRequest);
    SIMPLE(builder_deposit_request, BuilderDepositRequest);
    SIMPLE(builder_exit_request, BuilderExitRequest);
    SIMPLE(execution_payload_bid, SignedExecutionPayloadBid);
    SIMPLE(payload_attestation, PayloadAttestation);
    OP(randao, BeaconBlockBody, "body", randao);
    OP(block_header, BeaconBlock, "block", block_header);
    OP(bls_to_execution_change, SignedBlsToExecutionChange, "address_change", bls_to_execution_change);
    OP(voluntary_exit_churn, SignedVoluntaryExit, "voluntary_exit", voluntary_exit);
    OP(parent_execution_payload, BeaconBlock, "block", parent_execution_payload);
    OP(builder_pq_registration_request, BuilderPqRegistrationRequest, name, builder_pq_registration);
    OP(validator_pq_registration_request, ValidatorPqRegistrationRequest, name,
       validator_pq_registration);
    if (name == "withdrawals" && s.has(Fork::Gloas))
        return [](Step &step) { step.process_expected_withdrawals(); };
    OP(withdrawals, ExecutionPayload, "execution_payload", withdrawals);
#undef SIMPLE
#undef OP
    if (name == "execution_payload") {
        bool valid = text(dir / "execution.yaml").find("execution_valid: true") != std::string::npos;
        return [body = decode<BeaconBlockBody>(s, raw("body")), valid](Step &step) {
            step.process_execution_payload(body);
            ensure(valid, "mock execution layer rejected payload");
        };
    }
    if (name == "attestation")
        return [a = decode<Attestation>(s, raw(name)), slot = number(meta, "parent_slot")](Step &step) {
            step.process_attestation(a, slot);
        };
    throw std::runtime_error("unknown operation");
}
static void check_shuffle(const Spec &s, const fs::path &dir) {
    auto data = text(dir / "mapping.yaml");
    auto seed = unhex(data.substr(data.find("0x"), 66));
    auto count = number(data, "count");
    std::vector<u64> items(count);
    std::iota(items.begin(), items.end(), 0);
    auto list = std::string_view(data).substr(data.find("mapping:") + 8);
    if (!count) {
        ensure(list.find("[]") != list.npos, "expected empty shuffle");
        return;
    }
    Shuffle order(chunk(seed), count, s.shuffle_round_count);
    order.apply(items);
    for (usize i = 0; i < count; ++i) {
        list.remove_prefix(list.find_first_of("0123456789"));
        auto expected = number(list);
        ensure(items[i] == expected && order.at(i) == expected, "wrong shuffle");
        list.remove_prefix(list.find_first_not_of("0123456789"));
    }
}
static void rewards(Step &step, const fs::path &dir) {
    auto parts = step.reward_parts();
    std::vector<std::string> names{"source", "target", "head"};
    if (!step.s.has(Fork::Altair))
        names.emplace_back("inclusion_delay");
    names.emplace_back("inactivity_penalty");
    ensure(parts.size() == names.size(), "wrong number of reward parts");
    for (usize i = 0; i < parts.size(); ++i) {
        auto &part = parts[i];
        Buffer got(8);
        offset_to(got, 0, 8);
        offset_to(got, 4, 8 + 8 * part.rewards.size());
        for (auto x : part.rewards)
            append(got, little(x));
        for (auto x : part.penalties)
            append(got, little(x));
        ensure(got == read_file(dir / (names[i] + "_deltas.ssz_snappy")), "wrong reward deltas");
    }
}
void check_state_case(Spec s, const fs::path &dir, const std::string &suite, const std::string &name) {
    const bool teku = suite == "teku_fuzz";
    auto target = s.fork;
    bool has_config = fs::exists(dir / "config.yaml");
    if (has_config)
        configure(s, dir / "config.yaml");
    else
        for (auto fork : FORKS)
            if (fork <= target)
                s.epochs[usize(fork)] = 0;
    auto meta = fs::exists(dir / "meta.yaml") ? text(dir / "meta.yaml") : "";
    s.checks_signatures = !teku && number(meta, "bls_setting") != 2;
    if (suite == "networking")
        return check_custody(s, meta, name);
    if (suite == "shuffling")
        return check_shuffle(s, dir);
    if (suite == "fork" || suite == "transition")
        s.fork = FORKS.at(usize(target) - 1);
    if (suite == "transition")
        s.epochs[usize(target)] = number(meta, "fork_epoch");
    auto get = [&](std::string file) { return read_file(dir / (file + ".ssz_snappy")); };
    if (suite == "genesis") {
        if (name == "validity") {
            auto expected = text(dir / "is_valid.yaml").starts_with("true");
            ensure(valid_genesis(s, decode<BeaconState>(s, get("genesis"))) == expected,
                   "wrong genesis validity");
            return;
        }
        auto eth = text(dir / "eth1.yaml");
        auto block_hash = unhex(eth.substr(eth.find("0x"), 66));
        std::vector<Deposit> deposits;
        for (usize i = 0; i < number(meta, "deposits_count"); ++i)
            deposits.push_back(decode<Deposit>(s, get("deposits_" + std::to_string(i))));
        auto state = genesis(s, chunk(block_hash), number(eth, "eth1_timestamp"), deposits);
        ensure(encode(s, state) == get("state"), "wrong genesis state");
        return;
    }
    auto run = [&](std::string pre, std::string post, bool full_epoch) {
        auto state = decode<BeaconState>(s, get(pre));
        if (suite == "fork" && !has_config)
            s.epochs[usize(target)] = state.slot / s.slots_per_epoch;
        Shared shared;
        Step step(s, state, shared);
        if (suite == "rewards")
            return rewards(step, dir);
        std::function<void(Step &)> apply;
        if (teku && name == "execution_payload") {
            auto body = decode<BeaconBlockBody>(s, get("body"));
            apply = [body = std::move(body)](Step &st) { st.process_execution_payload(body); };
        } else if (suite == "operations" || (teku && name != "blocks"))
            apply = operation(s, dir, name, meta);
        else if (suite == "fork")
            apply = [&](Step &st) { st.upgrade(target); };
        else if (suite == "epoch_processing")
            apply = [&](Step &st) {
                if (full_epoch)
                    st.process_epoch();
                else
                    run_epoch(st, name);
            };
        else if (suite == "sanity" && name == "slots") {
            auto count = number(text(dir / "slots.yaml"));
            apply = [&state, count](Step &st) { st.process_slots(add(state.slot, count)); };
        } else {
            std::vector<SignedBeaconBlock> blocks;
            auto count = teku ? 2 : number(meta, "blocks_count", UINT64_MAX);
            ensure(count < 100000, "missing or excessive block count");
            for (usize i = 0; i < count; ++i) {
                auto before = meta.find("fork_block:") != meta.npos && i <= number(meta, "fork_block");
                blocks.push_back(decode<SignedBeaconBlock>(s.at(before ? s.fork : target),
                                                           get("blocks_" + std::to_string(i))));
            }
            apply = [chain = std::move(blocks)](Step &st) {
                for (auto &block : chain)
                    st.apply(block);
            };
        }
        bool valid = fs::exists(dir / (post + ".ssz_snappy"));
        try {
            apply(step);
            step.settle();
        } catch (const Invalid &) {
            if (valid)
                throw;
            return;
        }
        ensure(valid, "accepted invalid transition");
        auto expected = get(post);
        ensure(encode(step.s, state) == expected, "post-state bytes differ");
        ensure(step.state_root() == hash_tree_root(step.s, decode<BeaconState>(step.s, expected)),
               "cached root differs");
    };
    run("pre", "post", false);
    if (suite == "epoch_processing" && fs::exists(dir / "pre_epoch.ssz_snappy"))
        run("pre_epoch", "post_epoch", true);
}
} // namespace cl
