// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/archive_req.hpp"
#include "cl/execution.hpp"
#include "cl/fork_choice.hpp"
#include <json.hpp>

namespace cl {
struct ArchiveForkOptions {
    bool enabled = false;
    fs::path block, envelope;
};
// A snapshot of an actual fork-choice store. No state references, file
// handles or mutable caches survive publication of the JSON responses.
struct ForkChoiceDebug {
    std::string heads, tree, legacy;

    ForkChoiceDebug(const ArchiveResponder &archive, const ArchiveForkOptions &options, const Spec &s,
                    BeaconState initial, const Root &trusted, u64 end, const Root &terminal,
                    const Root &post) {
        using Json = nlohmann::json;
        using std::to_string;
        const bool split = s.has(Fork::Gloas);
        auto load = [&](const fs::path &path) {
            ensure(fs::is_regular_file(fs::symlink_status(path)) && path.extension() == ".ssz" &&
                       fs::file_size(path) <= s.max_payload_size,
                   "expected bounded SSZ fork-choice input");
            return read_file(path);
        };
        auto first_slot = initial.slot;
        auto root = latest_root(s, initial, trusted);
        BeaconBlock anchor;
        if (!first_slot) {
            anchor = zero<BeaconBlock>(s);
            anchor.state_root = trusted;
            if (split)
                anchor.body.signed_execution_payload_bid.message = initial.latest_execution_payload_bid;
            ensure(hash_tree_root(s, anchor) == root, "fork-choice genesis block mismatch");
        } else {
            auto block = decode<SignedBeaconBlock>(s, load(options.block));
            ensure(block.message.slot == first_slot && block.message.state_root == trusted &&
                       hash_tree_root(s, block.message) == root,
                   "fork-choice anchor block mismatch");
            Shared cache;
            Step step(s, initial, cache);
            step.expect_block_signature(block);
            step.settle();
            anchor = std::move(block.message);
            if (split)
                ensure(anchor.body.signed_execution_payload_bid.message ==
                               initial.latest_execution_payload_bid &&
                           initial.latest_execution_payload_bid.slot == first_slot,
                       "fork-choice anchor bid mismatch");
            else
                ensure(execution_header(s, anchor.body.execution_payload) ==
                               initial.latest_execution_payload_header &&
                           anchor.body.execution_payload.timestamp == step.time_at(first_slot),
                       "fork-choice anchor execution header mismatch");
        }
        ForkChoice store(s, std::move(initial), anchor);
        // An archive records neither arrival times nor Engine receipts.
        // Use the end of each slot to avoid awarding a proposer boost.
        auto unverified = [](const Spec &spec, const NewPayloadRequest &req) {
            ensure(execution_hash(spec, req) == req.execution_payload.block_hash,
                   "fork-choice execution hash mismatch");
            return Verdict{Verdict::Syncing};
        };
        if (split && first_slot) {
            auto envelope = archive.envelope_at(first_slot);
            if (!options.envelope.empty()) {
                ensure(!envelope, "duplicate fork-choice anchor envelope");
                envelope = load(options.envelope);
            }
            if (envelope)
                store.envelope(decode<SignedExecutionPayloadEnvelope>(s, *envelope), true, unverified);
        }
        for (u64 slot = first_slot + 1; slot <= end; ++slot) {
            auto next = add(store.genesis_ms(), multiply(add(slot, 1), s.slot_duration_ms));
            store.tick(next - 1);
            if (auto block = archive.block_at(slot)) {
                store.block(decode<SignedBeaconBlock>(s, *block), true, unverified);
                if (auto envelope = archive.envelope_at(slot))
                    store.envelope(decode<SignedExecutionPayloadEnvelope>(s, *envelope), true,
                                   unverified);
            }
        }
        ensure(store.contains(terminal) && hash_tree_root(s, store.state(terminal)) == post,
               "fork-choice terminal state mismatch");
        ensure(store.boost_root() == Root{}, "unexpected archive proposer boost");
        auto branch = [split](Branch b) {
            if (!split || b == Branch::Full)
                return "full";
            return b == Branch::Empty ? "empty" : "pending";
        };
        auto checkpoint = [](const Checkpoint &c) {
            return Json{{"root", hex(c.root)}, {"epoch", to_string(c.epoch)}};
        };
        // A trusted non-genesis state alone cannot prove its execution ancestry.
        auto optimistic = [&](const Root &r, Branch b) {
            return first_slot != 0 || store.optimistic(r, b);
        };
        Json tips = Json::array();
        for (const auto &tip : store.leaves())
            tips.push_back({{"root", hex(tip.root)},
                            {"slot", to_string(store.state(tip.root).slot)},
                            {"execution_optimistic", optimistic(tip.root, tip.status)},
                            {"payload_status", branch(tip.status)}});
        heads = Json{{"data", std::move(tips)}}.dump();

        auto selected = store.head();
        Json context{{"justified_checkpoint", checkpoint(store.justified())},
                     {"finalized_checkpoint", checkpoint(store.finalized())},
                     {"extra_data",
                      {{"source", "archive"},
                       {"arrival", "slot_end"},
                       {"availability", "assumed"},
                       {"head_root", hex(selected.root)},
                       {"head_payload_status", branch(selected.status)}}}};
        Json nodes = Json::array(), old = Json::array();
        for (usize i = 0; i < store.entries.size(); ++i) {
            const auto &e = store.entries[i];
            const bool first = e.parent == ForkChoice::none;
            const auto &parent = e.state.latest_block_header.parent_root;
            const auto &finalized = first ? e.justified : e.state.finalized_checkpoint;
            // Votes live on the block. Count positions, even if a single
            // validator filled several seats on this payload committee.
            usize cast = 0, present = 0, available = 0;
            for (auto &vote : e.votes)
                if (vote) {
                    ++cast;
                    present += vote->first;
                    available += vote->second;
                }
            for (auto b : {Branch::Pending, Branch::Empty, Branch::Full}) {
                if (b != Branch::Pending && (!split || (b == Branch::Full && !e.payload)))
                    continue;
                bool child = b != Branch::Pending;
                auto validity = optimistic(e.root, b) ? "optimistic" : "valid";
                // NodeV2 requires the raw balance, before the special
                // previous-slot ePBS comparison in ForkChoice::weight().
                auto weight = to_string(store.scores[i].weight[usize(b)]);
                Json node{{"slot", to_string(e.slot)},
                          {"block_root", hex(e.root)},
                          {"parent_root", hex(child ? e.root : parent)},
                          {"weight", weight},
                          {"validity", validity},
                          {"execution_block_hash",
                           hex(split && b != Branch::Full ? e.execution_parent : e.execution)}};
                if (!split) {
                    auto v1 = node;
                    v1["justified_epoch"] = to_string(e.justified.epoch);
                    v1["finalized_epoch"] = to_string(finalized.epoch);
                    old.push_back(std::move(v1));
                }
                node["payload_status"] = branch(b);
                node["parent_payload_status"] = child   ? Json("pending")
                                                : first ? Json(nullptr)
                                                        : Json(branch(Branch(e.kind)));
                node["justified_checkpoint"] = checkpoint(e.justified);
                node["finalized_checkpoint"] = checkpoint(finalized);
                node["payload_attester_count"] = to_string(cast);
                node["payload_availability_yes_count"] = to_string(present);
                node["payload_data_availability_yes_count"] = to_string(available);
                node["extra_data"] = Json::object();
                nodes.push_back(std::move(node));
            }
        }
        if (!split) {
            context["fork_choice_nodes"] = std::move(old);
            legacy = context.dump();
        }
        context["fork_choice_nodes"] = std::move(nodes);
        tree = Json{{"data", std::move(context)}}.dump();
    }
};
} // namespace cl
