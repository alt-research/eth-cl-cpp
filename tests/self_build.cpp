// SPDX-License-Identifier: GPL-3.0-only
// Feed the bridge authenticated signed envelopes from Chain::validate_execution.
// This callback checks SSZ consistency, not a replacement for an execution engine.
#include "cl/execution.hpp"
#include "cl/izar_proposal.hpp"
#include "cl/node.hpp"
#include "cl/self_build.hpp"
#include <iostream>

using namespace cl;
namespace {
struct Candidate {
    Spec spec;
    BeaconState state;
    Root parent;
    BeaconBlockBody body;
};

usize negatives(const Candidate &c, const NewPayloadRequest &r) {
    const auto &s = c.spec;
    const auto &requests = c.body.parent_execution_requests;
    const auto &keys = c.body.signed_execution_payload_bid.message.blob_kzg_commitments;
    usize count = 0;
    auto reject = [&](const char *why, auto f) {
        try {
            f();
        } catch (const Invalid &e) {
            if (std::string_view(e.what()).find(why) == std::string_view::npos)
                throw;
            ++count;
            return;
        }
        throw Invalid("accepted mismatched self-build");
    };
    auto changed = [&](const char *why, auto change, bool rehash = true) {
        auto bad = r;
        change(bad);
        if (rehash)
            bad.execution_payload.block_hash = execution_hash(s, bad);
        reject(why, [&] { self_build_bid(s, c.state, c.parent, requests, bad, keys.items()); });
    };
    auto unchecked = s;
    unchecked.checks_signatures = false;
    reject("verified", [&] { self_build_bid(unchecked, c.state, c.parent, requests, r, keys.items()); });
    reject("parent", [&] { self_build_bid(s, c.state, Root{}, requests, r, keys.items()); });
    auto wrong = requests;
    wrong.deposits.push_back({});
    reject("requests", [&] { self_build_bid(s, c.state, c.parent, wrong, r, keys.items()); });
    changed("slot", [](auto &x) { ++x.execution_payload.slot_number; });
    changed("parent", [](auto &x) { x.parent_beacon_block_root[0] ^= 1; });
    changed("execution fields", [](auto &x) { ++x.execution_payload.timestamp; });
    changed("execution fields", [](auto &x) { x.execution_payload.gas_used = UINT64_MAX; });
    changed("execution fields", [](auto &x) { x.execution_payload.transactions.push_back({}); });
    changed(requests == ExecutionRequests{} ? "another payload" : "missing payload",
            [](auto &x) { x.execution_payload.parent_hash[0] ^= 1; });
    changed("randomness", [](auto &x) { x.execution_payload.prev_randao[0] ^= 1; });
    changed("withdrawals", [](auto &x) {
        auto &w = x.execution_payload.withdrawals;
        if (w.empty())
            w.push_back({});
        else
            ++w.edit(0).amount;
    });
    changed("execution hash", [](auto &x) { x.execution_payload.block_hash[0] ^= 1; }, false);
    changed("execution hash", [](auto &x) { x.execution_requests.withdrawals.push_back({}); }, false);
    changed("blob count", [](auto &x) { x.versioned_hashes.push_back({}); });
    changed("blob count", [](auto &x) { ++x.execution_payload.blob_gas_used; });
    auto wrong_keys = keys.to_vec();
    auto bad = r;
    if (wrong_keys.empty()) {
        wrong_keys.push_back({});
        bad.versioned_hashes.push_back({});
        bad.execution_payload.blob_gas_used += 131072;
    } else {
        wrong_keys[0][0] ^= 1;
    }
    reject("commitment", [&] { self_build_bid(s, c.state, c.parent, requests, bad, wrong_keys); });
    if (!s.has(Fork::Heze))
        changed(
            "encoding", [](auto &x) { x.execution_requests.builder_pq_registrations.push_back({}); },
            false);
    return count;
}

void run(int argc, char **argv) {
    ensure(argc >= 6, "self-build-test CONFIG STATE STATE_ROOT ENVELOPE_DIR SIGNED_BLOCK ...");
    auto s = read_network(text(argv[1]));
    auto state = load_state(s, read_file(argv[2]));
    Options o;
    o.quiet = true;
    o.envelopes = argv[4];
    ensure(fs::is_directory(o.envelopes), "missing envelopes");
    Chain chain(s, state, o);
    ensure(hex(chain.root) == argv[3], "trusted root mismatch");
    std::optional<Candidate> previous;
    usize checked = 0, zeros = 0, blobs = 0, rejected = 0, requests = 0, parents = 0, empty = 0;
    Shared cache;
    chain.execute = [&](const Spec &fork, const NewPayloadRequest &r) {
        if (!fork.has(Fork::Gloas))
            return;
        ensure(previous.has_value(), "missing proposal context");
        auto &c = *previous;
        Step view(c.spec, c.state, cache);
        view.process_slots(r.execution_payload.slot_number);
        c.spec = view.s;
        const auto &original = c.body.signed_execution_payload_bid;
        const auto &keys = original.message.blob_kzg_commitments;
        auto zero = original.message.fee_recipient == Address{};
        auto before = view.state_root();
        auto bid =
            self_build_bid(fork, c.state, c.parent, c.body.parent_execution_requests, r, keys.items(),
                           zero ? SelfBuildRecipient::Zero : SelfBuildRecipient::Payload);
        ensure(bid == original && encode(fork, bid) == encode(fork, original),
               "reconstructed bid differs");
        ensure(bid.message.value == 0 && !bid.message.execution_payment &&
                   bid.message.builder_index == SELF_BUILD,
               "unexpected payment or builder");
        if (!checked) {
            rejected = negatives(c, r);
            if (fork.has(Fork::Izar)) {
                IzarProposalInputs inputs{};
                inputs.bid = bid;
                inputs.reveal = c.body.vrf_reveal;
                inputs.parent_requests = c.body.parent_execution_requests;
                auto proposal = assemble_izar_proposal(fork, c.state, c.parent, inputs);
                ensure(proposal.block.body.signed_execution_payload_bid == original,
                       "unsigned proposal changed bid");
            }
        }
        ensure(before == view.state_root(), "modified proposal state");
        ++checked;
        zeros += zero;
        blobs += keys.size();
        requests += r.execution_requests != ExecutionRequests{};
        parents += c.body.parent_execution_requests != ExecutionRequests{};
        empty += c.state.latest_block_header.slot &&
                 original.message.parent_block_hash != c.state.latest_execution_payload_bid.block_hash;
    };
    for (int i = 5; i < argc; ++i) {
        auto raw = read_file(argv[i]);
        Candidate next{chain.step.s, state, chain.head, {}};
        // The child confirms which previous bid was included. No envelope is
        // fabricated for the skipped slot 133 on the public Orb branch.
        chain.apply(raw);
        if (chain.step.s.has(Fork::Gloas)) {
            next.body = decode<SignedBeaconBlock>(chain.step.s, raw).message.body;
            previous = std::move(next);
        }
    }
    chain.finish();
    ensure(checked && checked == chain.verified_envelopes, "missing checked bids");
    std::cout << "blocks " << chain.blocks << " bids " << checked << " zero_recipients " << zeros
              << " blobs " << blobs << " requests " << requests << " parent_requests " << parents
              << " empty_parents " << empty << " rejected " << rejected << " block_root "
              << hex(chain.head) << " state_root " << hex(chain.root) << "\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "self-build-test " << e.what() << "\n";
        return 1;
    }
}
