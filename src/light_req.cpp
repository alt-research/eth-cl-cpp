// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_req.hpp"
#include "cl/node.hpp"

namespace cl {
std::pair<ArchiveResponder, LightResponder>
LightResponder::open(Spec network, BeaconState initial, const Root &trusted, const Root &terminal,
                     std::span<const fs::path> ranges, const ArchiveResponder::Replay &observe,
                     std::optional<u64> current_slot) {
    LightResponder result(network, initial.genesis_validators_root);
    std::optional<LightCollector> light;
    std::map<u64, Forked<LightClientBootstrap>> seeds;
    u64 first = 0;
    ensure(network.checks_signatures, "signed light archive required");
    ensure(!network.has(Fork::Izar), "Izar has no sync committees");
    if (!initial.slot && network.has(Fork::Altair)) {
        auto block = zero<BeaconBlock>(network);
        block.state_root = trusted;
        if (network.has(Fork::Gloas))
            block.body.signed_execution_payload_bid.message = initial.latest_execution_payload_bid;
        auto root = hash_tree_root(network, block);
        if (root == latest_root(network, initial, trusted)) {
            light.emplace(network, block, initial);
            seeds.emplace(0, light->indexed_bootstrap(root));
        }
    }
    // The archive verifier authenticates each proposer, sync aggregate, parent
    // link and state transition. Nothing escapes until it checks the final head.
    auto replay = [&](const Spec &s, const BeaconState &post, const Root &root, View raw) {
        ensure(!s.has(Fork::Izar), "Izar has no sync committees");
        if (observe)
            observe(s, post, root, raw);
        if (root == terminal)
            result.network = s;
        if (!s.has(Fork::Altair))
            return;
        auto block = decode<SignedBeaconBlock>(s, raw);
        if (!light) {
            first = post.slot;
            light.emplace(s, block.message, post);
        } else
            light->block(block.message, post);
        const auto period = post.slot / s.slots_per_epoch / s.epochs_per_sync_committee_period;
        if (!seeds.contains(period))
            seeds.emplace(period, light->indexed_bootstrap(root));
        const auto &cp = post.finalized_checkpoint;
        bool advanced = cp.epoch > light->finalized().epoch;
        if (advanced && multiply(cp.epoch, s.slots_per_epoch) < first) {
            // A partial archive may finalize an older block without its body.
            // Delay pruning until finality falls inside verified history.
            if (root == terminal)
                light.reset();
            return;
        }
        if (advanced || root == terminal)
            light->select(root);
    };
    ArchiveResponder branch(network, std::move(initial), trusted, terminal, ranges, replay,
                            current_slot);
    ensure(result.network.has(Fork::Altair), "light updates require Altair or later");
    ensure(!branch.network_spec().has(Fork::Izar), "Izar has no sync committees");
    if (!light)
        return {std::move(branch), std::move(result)};

    auto checked_store = [&](const Root &root, const Forked<LightClientBootstrap> &bootstrap) {
        const auto &[fork, value] = bootstrap;
        ensure(branch.block_slot(root) == value.header.beacon.slot, "unselected light bootstrap");
        return LightStore(result.network.at(fork), result.genesis, root, value);
    };
    for (const auto &[root, value] : light->bootstraps()) {
        checked_store(root, value);
        result.bootstraps.emplace(root, value);
    }
    if (!result.bootstraps.contains(terminal)) {
        auto tip = light->indexed_bootstrap(terminal);
        checked_store(terminal, tip);
        result.bootstraps.emplace(terminal, std::move(tip));
    }

    // The best update may have insufficient participation to learn the next
    // committee. Validate each period from its own verified first post-state.
    const auto now = branch.block_slot(terminal).value();
    for (const auto &[period, update] : light->best()) {
        const auto &seed = seeds.at(period);
        auto root = hash_tree_root(result.network, seed.second.header.beacon);
        auto store = checked_store(root, seed);
        store.apply(update->first, update->second, now);
        result.best.emplace(period, update);
    }
    if (auto latest = light->finality()) {
        const auto &[fork, update] = *latest;
        result.latest_optimistic.emplace(fork, LightClientOptimisticUpdate{update.attested_header,
                                                                           update.sync_aggregate,
                                                                           update.signature_slot});
        const auto &path = update.finality_branch;
        if (std::any_of(path.begin(), path.end(), [](const Root &r) { return r != Root{}; })) {
            const auto spec = result.network.at(fork);
            Root leaf{};
            if (update.finalized_header != zero<LightClientHeader>(spec))
                leaf = hash_tree_root(spec, update.finalized_header.beacon);
            const u64 index = fork >= Fork::Gloas ? 735 : fork >= Fork::Electra ? 169 : 105;
            const Proof proof{leaf, index, path.to_vec()};
            ensure(proof.verifies(update.attested_header.beacon.state_root),
                   "invalid light finality proof");
            result.latest_finality = std::move(latest);
        }
    }
    return {std::move(branch), std::move(result)};
}

const Forked<LightClientBootstrap> *LightResponder::bootstrap(const Root &root) const {
    auto it = bootstraps.find(root);
    return it == bootstraps.end() ? nullptr : &it->second;
}
std::vector<const Forked<LightClientUpdate> *> LightResponder::updates(u64 start, u64 count) const {
    std::vector<const Forked<LightClientUpdate> *> result;
    auto it = best.lower_bound(start);
    if (it == best.end())
        return result;
    const auto first = it->first;
    // Subtract instead of forming an overflowing end period.
    for (; result.size() < 128 && it != best.end() && it->first - start < count &&
           it->first - first == result.size();
         ++it)
        result.push_back(it->second.get());
    return result;
}

void LightResponder::respond(rpc::Protocol method, View request,
                             const std::function<void(View)> &send) const {
    using enum rpc::Protocol;
    ensure(method == LightBootstrap || method == LightUpdates || method == LightFinality ||
               method == LightOptimistic,
           "unsupported light protocol");
    const auto query = rpc::Request::read(network, method, request);
    rpc::Response response(network, genesis, query);
    auto emit = [&](const auto &item) {
        if (item)
            send(response.write(item->second));
        else
            send(response.write(rpc::Error{3, {}}));
    };
    if (method == LightBootstrap)
        emit(bootstrap(std::get<Root>(query.params)));
    else if (method == LightUpdates) {
        auto range = std::get<rpc::Range>(query.params);
        for (auto item : updates(range.start, range.count))
            emit(item);
    } else if (method == LightFinality)
        emit(finality());
    else
        emit(optimistic());
    response.finish();
}
} // namespace cl
