// SPDX-License-Identifier: GPL-3.0-only
// Offline Izar proposal assembly. No network client, signing keys or signer.
#include "cl/execution.hpp"
#include "cl/izar_proposal.hpp"
#include "cl/node.hpp"
#include "cl/publish.hpp"
#include <charconv>
#include <iostream>
#include <map>
#include <set>
#include <sys/stat.h>

using namespace cl;
namespace {
constexpr auto usage = R"(izar-proposal extract CONFIG STATE STATE_ROOT SIGNED_BLOCK DIR
izar-proposal build CONFIG STATE STATE_ROOT SLOT --bid FILE --vrf FILE --out FILE
    [--parent-envelope FILE | --empty-parent] [--graffiti FILE]
    [--proposer-slashings FILE] [--attester-slashings FILE] [--singles FILE]
    [--input-priority]

STATE must be an Izar post-block checkpoint. STATE_ROOT is its trusted 0x root.
Extract checks the signed transition before exporting SSZ inputs to a new directory.
Build writes a new unsigned BeaconBlock SSZ file. No signing or publishing.
)";

using Singles = Seq<SingleAttestation, Shape::Unlimited>;

u64 decimal(std::string_view arg) {
    u64 n = 0;
    auto [end, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), n);
    ensure(ec == std::errc{} && end == arg.data() + arg.size() && std::to_string(n) == arg,
           "invalid proposal slot");
    return n;
}

void extract(Chain &chain, const fs::path &source, const fs::path &dir) {
    auto &step = chain.step;
    auto &s = step.s;
    const auto signed_block = decode<SignedBeaconBlock>(s, read_file(source));
    const auto &block = signed_block.message;
    auto slot = block.slot;
    ensure(slot > step.state.slot && slot - step.state.slot <= Options{}.max_gap &&
               block.parent_root == chain.head,
           "signed block does not extend checkpoint");
    step.apply(signed_block);
    const auto &body = block.body;
    Singles votes;
    for (const auto &att : body.attestations) {
        const auto ids = step.attesters(att);
        ensure(ids.size() == att.pq_signatures.size(), "wrong Izar signature count");
        const auto &cs = step.committees(att.data.target.epoch);
        std::map<u64, u64> committee;
        for (u64 i = 0; i < cs.per_slot; ++i)
            if (att.committee_bits.get(i))
                for (auto id : cs.get(s, att.data.slot, i))
                    ensure(committee.emplace(id, i).second, "ambiguous committee");
        for (usize j = 0; j < ids.size(); ++j)
            votes.push_back({.committee_index = committee.at(ids[j]),
                             .attester_index = ids[j],
                             .data = att.data,
                             .pq_signature = att.pq_signatures[j]});
    }
    ensure(mkdir(dir.c_str(), 0700) == 0, "cannot create new parts directory");
    publish(dir / "bid.ssz", encode(s, body.signed_execution_payload_bid));
    publish(dir / "vrf.ssz", encode(s, body.vrf_reveal));
    publish(dir / "graffiti.ssz", encode(s, body.graffiti));
    publish(dir / "proposer-slashings.ssz", encode(s, body.proposer_slashings));
    publish(dir / "attester-slashings.ssz", encode(s, body.attester_slashings));
    publish(dir / "singles.ssz", encode(s, votes));
    std::cout << "slot " << slot << " votes " << votes.size() << " block_root "
              << hex(hash_tree_root(s, block)) << " state_root " << hex(block.state_root)
              << " signing_root "
              << hex(step.message(block, DOMAIN_BEACON_PROPOSER, step.current_epoch())) << "\n";
}

void build(Chain &chain, int argc, char **argv) {
    auto &step = chain.step;
    auto &s = step.s;
    auto &state = step.state;
    auto slot = decimal(argv[5]);
    ensure(slot > state.slot && slot - state.slot <= Options{}.max_gap, "slot outside proposal window");
    IzarProposalInputs inputs;
    Singles votes;
    std::set<std::string_view> seen;
    fs::path envelope, output;
    for (int i = 6; i < argc; ++i) {
        std::string_view flag(argv[i]);
        ensure(seen.insert(flag).second, "duplicate option");
        auto file = [&]() {
            ensure(++i < argc && argv[i][0] && !std::string_view(argv[i]).starts_with("--"),
                   "missing file argument");
            return fs::path(argv[i]);
        };
        auto load = [&]<class T>(T &value) { value = decode<T>(s, read_file(file())); };
        if (flag == "--bid")
            load(inputs.bid);
        else if (flag == "--vrf")
            load(inputs.reveal);
        else if (flag == "--graffiti")
            load(inputs.graffiti);
        else if (flag == "--proposer-slashings")
            load(inputs.proposer_slashings);
        else if (flag == "--attester-slashings")
            load(inputs.attester_slashings);
        else if (flag == "--singles")
            load(votes);
        else if (flag == "--parent-envelope")
            envelope = file();
        else if (flag == "--empty-parent")
            continue;
        else if (flag == "--out")
            output = file();
        else if (flag == "--input-priority")
            inputs.order = IzarVoteOrder::InputPriority;
        else
            throw Invalid("unknown option");
    }
    ensure(seen.contains("--bid") && seen.contains("--vrf") && !output.empty(),
           "required --bid, --vrf and --out");
    const auto &bid = inputs.bid.message;
    ensure(bid.slot == slot && bid.parent_block_root == chain.head, "wrong bid slot or parent");
    const bool pending =
        state.slot && state.latest_execution_payload_bid.block_hash != state.latest_block_hash;
    const bool empty = seen.contains("--empty-parent");
    ensure((!envelope.empty() || empty) == pending && !(empty && !envelope.empty()),
           "choose exactly one parent variant for a pending bid");
    if (!envelope.empty()) {
        auto parent = verify_envelope(
            step, decode<SignedExecutionPayloadEnvelope>(s, read_file(envelope)), chain.head);
        ensure(execution_hash(s, parent) == parent.execution_payload.block_hash &&
                   bid.parent_block_hash == parent.execution_payload.block_hash,
               "wrong full parent execution hash");
        inputs.parent_requests = std::move(parent.execution_requests);
    } else
        ensure(bid.parent_block_hash == state.latest_block_hash, "wrong execution parent");
    inputs.singles = votes.items();
    step.process_slots(slot);
    auto candidate = assemble_izar_proposal(s, std::move(state), chain.head, inputs);
    ensure(!candidate.invalid, "ineligible or unverified single attestation");
    publish(output, encode(s, candidate.block));
    std::cout << "slot " << slot << " proposer " << candidate.block.proposer_index << " parent_root "
              << hex(chain.head) << " block_root " << hex(candidate.block_root) << " state_root "
              << hex(candidate.block.state_root) << " signing_root " << hex(candidate.signing_root)
              << " groups " << candidate.block.body.attestations.size() << " votes "
              << candidate.selected << " duplicates " << candidate.duplicates << " no_new_flags "
              << candidate.no_new_flags << " over_budget " << candidate.over_budget << "\n";
}

void run(int argc, char **argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return;
    }
    ensure(argc >= 7, usage);
    const std::string_view mode(argv[1]), root(argv[4]);
    ensure(mode == "build" || (mode == "extract" && argc == 7), usage);
    ensure(root.size() == 66 && root.starts_with("0x"), "expected 32-byte 0x root");
    const auto anchor = chunk(unhex(root));
    auto s = read_network(text(argv[2]));
    auto state = load_state(s, read_file(argv[3]));
    ensure(s.fork == Fork::Izar && state.slot == state.latest_block_header.slot,
           "expected Izar post-block checkpoint");
    Options opts;
    Chain chain(s, state, opts);
    ensure(chain.root == anchor, "trusted state root mismatch");
    if (mode == "extract")
        extract(chain, argv[5], argv[6]);
    else
        build(chain, argc, argv);
}
} // namespace

int main(int argc, char **argv) {
    try {
        run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "izar-proposal: " << e.what() << "\n";
        return 1;
    }
}
