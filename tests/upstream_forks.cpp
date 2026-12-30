// SPDX-License-Identifier: GPL-3.0-only
// Test adapter. Only the Python fixture reader knows the expected results.
#include "cl/io.hpp"
#include "cl/light.hpp"
#include <iostream>
#include <json.hpp>

namespace {
using namespace cl;
using Json = nlohmann::json;

template <usize N> Bytes<N> bytes(const Json &value) {
    auto raw = unhex(value.get<std::string>());
    ensure(raw.size() == N, "incorrect fixture width");
    Bytes<N> out;
    std::copy_n(raw.begin(), N, out.begin());
    return out;
}

Json indices(Fork fork) {
    Spec s(true, fork);
    auto state = zero<BeaconState>(s);
    state.finalized_checkpoint.root[0] = 1;
    state.current_sync_committee.aggregate_pubkey[0] = 2;
    state.next_sync_committee.aggregate_pubkey[0] = 3;
    auto root = hash_tree_root(s, state);
    auto result = Json::array();
    auto check = [&](Proof proof, const Root &leaf, const Root &expected) {
        ensure(proof.leaf == leaf && proof.verifies(expected), "wrong proof");
        proof.leaf[0] ^= 1;
        ensure(!proof.verifies(expected), "altered leaf accepted");
        result.push_back(proof.index);
    };
    check(state_proof(s, state, 20), state.finalized_checkpoint.root, root);
    check(state_proof(s, state, 22), hash_tree_root(s, state.current_sync_committee), root);
    check(state_proof(s, state, 23), hash_tree_root(s, state.next_sync_committee), root);
    if (s.has(Fork::Capella)) {
        auto body = zero<BeaconBlockBody>(s);
        body.execution_payload.block_hash[0] = 4;
        auto &parent = body.signed_execution_payload_bid.message.parent_block_hash;
        parent[0] = 5;
        check(execution_proof(s, body),
              s.has(Fork::Gloas) ? parent : hash_tree_root(s, body.execution_payload),
              hash_tree_root(s, body));
    }
    return result;
}

Json run(const Json &row) {
    auto op = row.at("op").get<std::string>();
    if (op == "indices")
        return indices(parse_fork(row.at("fork").get<std::string>()));
    if (op == "domain") {
        Spec s;
        BeaconState state;
        state.genesis_validators_root = bytes<32>(row.at("genesis"));
        state.fork = {bytes<4>(row.at("previous")), bytes<4>(row.at("current")),
                      row.at("transition").get<u64>()};
        Shared shared;
        auto purpose = row.at("purpose");
        ensure(purpose == "deposit" || purpose == "exit" || purpose == "attester", "unknown purpose");
        auto kind = purpose == "deposit" ? DOMAIN_DEPOSIT
                    : purpose == "exit"  ? DOMAIN_VOLUNTARY_EXIT
                                         : DOMAIN_BEACON_ATTESTER;
        return hex(Step(s, state, shared).domain(kind, row.at("epoch").get<u64>()));
    }
    auto s = read_network(row.at("config").get<std::string>());
    if (op == "pause")
        return s.attester_slashings_disabled_epoch;
    auto epoch = row.at("epoch").get<u64>();
    if (op == "gas") {
        auto limit = s.scheduled_gas_limit(epoch);
        return limit ? Json(*limit) : Json(nullptr);
    }
    if (op == "blobs") {
        auto [since, count] = s.blob_parameters(epoch);
        return Json::array({since, count, s.max_blobs(epoch)});
    }
    auto fork = s.fork_at(epoch);
    if (op == "version")
        return hex(s.version(fork));
    if (op == "fork")
        return names[usize(fork)];
    if (op == "digest") {
        auto genesis = bytes<32>(row.at("genesis"));
        auto digest = fork_digest(s, epoch, genesis);
        ensure(digest_fork(s, digest, genesis) == fork, "fork digest roundtrip");
        return Json::array({names[usize(fork)], hex(s.version(fork)), hex(digest)});
    }
    throw std::runtime_error("unknown operation");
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
