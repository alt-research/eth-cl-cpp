// SPDX-License-Identifier: GPL-3.0-only
// Reconstruct an Izar proposal from typed inputs. The original state root
// and proposer signature are compared only after constructing the candidate.
#include "cl/execution.hpp"
#include "cl/izar_proposal.hpp"
#include "cl/node.hpp"
#include <iostream>
#include <map>

using namespace cl;
namespace {
using Votes = std::vector<SingleAttestation>;
Votes singles_from(Step &step, const BeaconBlockBody &body) {
    Votes singles;
    for (const auto &att : body.attestations) {
        const auto ids = step.attesters(att);
        ensure(ids.size() == att.pq_signatures.size(), "wrong Izar signature count");
        const auto &cs = step.committees(att.data.target.epoch);
        std::map<u64, u64> committee;
        for (u64 index = 0; index < cs.per_slot; ++index)
            if (att.committee_bits.get(index))
                for (auto id : cs.get(step.s, att.data.slot, index))
                    ensure(committee.emplace(id, index).second, "ambiguous committee");
        // Deliver the signatures in descending validator order. The pool
        // must independently recover the bitfields and ascending order.
        for (usize j = ids.size(); j-- > 0;)
            singles.push_back({.committee_index = committee.at(ids[j]),
                               .attester_index = ids[j],
                               .data = att.data,
                               .pq_signature = att.pq_signatures[j]});
    }
    return singles;
}

template <class F> void reject(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted incorrect proposal inputs");
}
void check_inputs(const Spec &s, const BeaconState &state, const Root &parent,
                  const IzarProposalInputs &input, const IzarProposal &correct,
                  const PqSignature &original_signature) {
    const auto before = hash_tree_root(s, state);
    auto altered = [&](auto change) {
        auto bad = input;
        change(bad);
        reject([&] { assemble_izar_proposal(s, state, parent, bad); });
    };
    reject([&] { assemble_izar_proposal(s, state, Root{}, input); });
    reject([&] { assemble_izar_proposal(s.at(Fork::Heze), state, parent, input); });
    auto unchecked = s;
    unchecked.checks_signatures = false;
    reject([&] { assemble_izar_proposal(unchecked, state, parent, input); });
    altered([](auto &v) { v.bid.message.slot++; });
    altered([](auto &v) { v.bid.message.parent_block_root[0] ^= 1; });
    altered([](auto &v) { v.bid.message.parent_block_hash[0] ^= 1; });
    altered([](auto &v) { v.bid.message.block_hash = v.bid.message.parent_block_hash; });
    altered([](auto &v) { v.bid.message.prev_randao[0] ^= 1; });
    altered([](auto &v) { v.bid.pq_signature[0] ^= 1; });
    altered([](auto &v) { v.bid.signature[0] ^= 1; });
    altered([](auto &v) { v.reveal.edit(0)[0] ^= 1; });
    altered([](auto &v) { v.reveal.pop(); });
    altered([](auto &v) { v.parent_requests.deposits.push_back({}); });
    altered([](auto &v) { v.proposer_slashings.push_back({}); });
    altered([](auto &v) { v.attester_slashings.push_back({}); });
    if (input.bid.message.builder_index == SELF_BUILD)
        altered([](auto &v) { v.bid.message.value = 1; });
    auto changed = input;
    changed.graffiti[0] ^= 1;
    auto second = assemble_izar_proposal(s, state, parent, changed);
    ensure(second.block.state_root != correct.block.state_root &&
               second.block_root != correct.block_root && second.signing_root != correct.signing_root &&
               !PqCheck{second.proposer_key, second.signing_root, original_signature}.valid(),
           "graffiti not committed by the proposal");
    ensure(hash_tree_root(s, state) == before, "assembler changed proposal state");
}

IzarProposalInputs from_parts(const BeaconBlockBody &body, const Votes &singles) {
    return {.bid = body.signed_execution_payload_bid,
            .reveal = body.vrf_reveal,
            .graffiti = body.graffiti,
            .parent_requests = {},
            .proposer_slashings = body.proposer_slashings,
            .attester_slashings = body.attester_slashings,
            .singles = singles,
            .order = IzarVoteOrder::InputPriority};
}

SignedBeaconBlock compare(const IzarProposal &proposal, usize votes,
                          const SignedBeaconBlock &reference) {
    ensure(proposal.selected == votes && proposal.block == reference.message,
           "reconstructed candidate differs from archived proposal");
    ensure(PqCheck{proposal.proposer_key, proposal.signing_root, reference.pq_signature}.valid(),
           "archived proposer signature failed");
    return {.message = proposal.block, .pq_signature = reference.pq_signature};
}

void vector_case(std::string_view preset, const fs::path &dir) {
    ensure(preset == "mainnet" || preset == "minimal", "unsupported preset");
    Spec s(preset == "minimal", Fork::Izar);
    if (fs::exists(dir / "config.yaml"))
        configure(s, dir / "config.yaml");
    else
        s.epochs.fill(0);
    auto state = decode<BeaconState>(s, read_file(dir / "pre.ssz_snappy"));
    Shared cache;
    Step step(s, state, cache);
    usize count = 0, external = 0, nonempty = 0, slashings = 0, regrouped = 0;
    while (true) {
        auto path = dir / ("blocks_" + std::to_string(count) + ".ssz_snappy");
        if (!fs::exists(path))
            break;
        auto raw = read_file(path);
        auto reference = decode<SignedBeaconBlock>(s, raw);
        auto &body = reference.message.body;
        auto parent = latest_root(s, state, step.state_root());
        auto slot = body.signed_execution_payload_bid.message.slot;
        ensure(slot >= state.slot && slot - state.slot <= s.slots_per_historical_root,
               "wrong proposal slot");
        if (slot > state.slot)
            step.process_slots(slot);
        auto singles = singles_from(step, body);
        auto request = from_parts(body, singles);
        request.parent_requests = body.parent_execution_requests;
        auto proposal = assemble_izar_proposal(s, state, parent, request);
        ensure(!proposal.invalid && !proposal.over_budget &&
                   proposal.selected + proposal.duplicates == singles.size(),
               "vector contains ineligible or unverified votes");
        // Some valid operation-stress vectors deliberately repeat data or
        // signers. The proposer spec requires one group for each data root.
        // Compare the full distinct vote sets. Validate the original signed
        // block separately and never attach its signature to the new grouping.
        if (proposal.block.body.attestations != body.attestations) {
            auto by_signer = [&](const Votes &votes) {
                std::map<std::pair<Root, u64>, PqSignature> out;
                for (const auto &vote : votes)
                    out.try_emplace(std::pair{hash_tree_root(s, vote.data), vote.attester_index},
                                    vote.pq_signature);
                return out;
            };
            auto expected = reference.message;
            expected.state_root = proposal.block.state_root;
            expected.body.attestations = proposal.block.body.attestations;
            ensure(proposal.block == expected &&
                       expected.body.attestations.size() < body.attestations.size() &&
                       by_signer(singles_from(step, expected.body)) == by_signer(singles) &&
                       !PqCheck{proposal.proposer_key, proposal.signing_root, reference.pq_signature}
                            .valid(),
                   "unexpected proposal difference");
            ++regrouped;
        } else {
            auto built = compare(proposal, singles.size(), reference);
            ensure(encode(s, built) == raw, "vector SSZ mismatch");
        }
        if (request.bid.message.builder_index != SELF_BUILD) {
            ++external;
            auto bad = request;
            bad.bid.pq_signature[0] ^= 1;
            reject([&] { assemble_izar_proposal(s, state, parent, bad); });
        }
        if (request.parent_requests != ExecutionRequests{}) {
            ++nonempty;
            auto bad = request;
            bad.parent_requests = {};
            reject([&] { assemble_izar_proposal(s, state, parent, bad); });
        }
        slashings += body.proposer_slashings.size() + body.attester_slashings.size();
        step.apply(reference);
        ++count;
    }
    ensure(fs::exists(dir / "post.ssz_snappy"), "invalid vector was accepted");
    ensure(count && encode(s, state) == read_file(dir / "post.ssz_snappy"),
           "vector post-state mismatch");
    std::cout << "blocks " << count << " external_bids " << external << " nonempty_requests " << nonempty
              << " slashings " << slashings << " regrouped " << regrouped << "\n";
}

void run(int argc, char **argv) {
    ensure(argc >= 6, "izar-proposal-test CONFIG STATE STATE_ROOT ENVELOPE_DIR SIGNED_BLOCK ...");
    const std::string_view raw(argv[3]);
    ensure(raw.size() == 66 && raw.starts_with("0x"), "expected 32-byte 0x root");
    const auto anchor = chunk(unhex(raw));
    auto s = read_network(text(argv[1]));
    auto state = load_state(s, read_file(argv[2]));
    ensure(s.fork == Fork::Izar, "expected Izar checkpoint");
    Options opts;
    opts.quiet = true;
    opts.envelopes = argv[4];
    ensure(fs::is_directory(opts.envelopes), "missing envelope directory");
    Chain chain(s, state, opts);
    ensure(chain.root == anchor, "trusted parent state root mismatch");
    Shared cache;
    usize selected = 0, groups = 0, self = 0, skipped = 0, nonempty_requests = 0;
    for (int i = 5; i < argc; ++i) {
        auto bytes = read_file(argv[i]);
        const auto reference = decode<SignedBeaconBlock>(s, bytes);
        const auto &body = reference.message.body;
        const auto &bid = body.signed_execution_payload_bid.message;
        ensure(bid.slot > state.slot && bid.slot - state.slot <= opts.max_gap,
               "bid slot outside replay window");
        ensure(bid.parent_block_root == chain.head, "bid does not extend checkpoint");
        auto proposal_state = state;
        Step view(s, proposal_state, cache);
        view.process_slots(bid.slot);
        auto singles = singles_from(view, body);
        auto request = from_parts(body, singles);
        if (state.latest_block_header.slot &&
            bid.parent_block_hash == state.latest_execution_payload_bid.block_hash) {
            // Obtain parent requests independently of the reference child.
            auto envelope = decode<SignedExecutionPayloadEnvelope>(
                s,
                read_file(opts.envelopes / (std::to_string(state.latest_block_header.slot) + ".ssz")));
            auto payload = verify_envelope(chain.step, envelope, chain.head);
            ensure(execution_hash(s, payload) == bid.parent_block_hash, "wrong parent execution hash");
            request.parent_requests = std::move(payload.execution_requests);
            nonempty_requests += request.parent_requests != ExecutionRequests{};
        } else if (state.latest_block_header.slot) {
            ++skipped;
        }
        const auto proposal = assemble_izar_proposal(s, proposal_state, chain.head, request);
        auto signed_block = compare(proposal, singles.size(), reference);
        if (i == 5)
            check_inputs(s, proposal_state, chain.head, request, proposal, reference.pq_signature);
        auto rebuilt = encode(s, signed_block);
        ensure(rebuilt == bytes, "archived Izar block bytes differ");
        chain.apply(rebuilt, bid.slot);
        ensure(chain.head == proposal.block_root && chain.root == proposal.block.state_root,
               "candidate commitment differs from signed transition");
        selected += proposal.selected;
        groups += proposal.block.body.attestations.size();
        self += bid.builder_index == SELF_BUILD;
    }
    chain.finish();
    std::cout << "blocks " << chain.blocks << " self_bids " << self << " skipped_payloads " << skipped
              << " envelopes " << chain.verified_envelopes << " nonempty_requests " << nonempty_requests
              << " groups " << groups << " votes " << selected << " head " << hex(chain.head)
              << " state " << hex(chain.root) << "\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 4 && std::string_view(argv[1]) == "--vector")
            vector_case(argv[2], argv[3]);
        else
            run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "izar-proposal-test: " << e.what() << "\n";
        return 1;
    }
}
