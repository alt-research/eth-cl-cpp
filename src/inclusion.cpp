// SPDX-License-Identifier: GPL-3.0-only
// Verify an Izar vote on a supplied branch. Only an independently trusted
// terminal root can identify the branch as canonical or finalized.
#include "cl/node.hpp"
#include <charconv>
#include <iostream>
#include <utility>

using namespace cl;
namespace {
constexpr auto usage = R"(inclusion CONFIG STATE STATE_ROOT VALIDATOR VOTE_SLOT BLOCK [BLOCK ...]
inclusion CONFIG STATE STATE_ROOT VALIDATOR --history BLOCK [BLOCK ...]
  --history           replace VOTE_SLOT to audit an epoch-aligned checkpoint
                      through --tip, with --pubkey and --genesis-root
  --vote-head ROOT    match only votes for this beacon block root
  --single-root ROOT  require this signed SingleAttestation SSZ root
  --pubkey KEY        require this validator's 40-byte public key
  --genesis-root ROOT require this genesis validators root
  --tip ROOT          require the last block to have this trusted root
  --payload-dir DIR   also verify signed execution envelopes from DIR/SLOT.ssz
  --audit-window      report inclusion or absence on the entire eligible branch
                      require --tip and --pubkey and omit vote filters
  --committee-summary count distinct included seats in this validator's
                      committee over the same verified window
  --anchor-slot N     audit from a post-block state up to one epoch before
                      VOTE_SLOT (default: start at VOTE_SLOT)
)";
u64 decimal(std::string_view value) {
    u64 n = 0;
    auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), n);
    ensure(error == std::errc{} && end == value.data() + value.size() && std::to_string(n) == value,
           "invalid decimal argument");
    return n;
}
Root read_root(std::string_view value) {
    ensure(value.size() == 66 && value.starts_with("0x"), "expected a 32-byte 0x root");
    return chunk(unhex(value));
}
struct Match {
    u64 slot, committee, position, signature_index;
    Root included_in, voted_head, data_root;
};
// Fix the seat order at the duty slot. Later aggregations can overlap,
// cover several committees, or vote for different heads. Count each
// assigned validator once regardless of the block in which it appears.
struct CommitteeSummary {
    u64 committee{};
    usize position{}, included{};
    std::vector<u64> members;
    std::vector<u8> seen;

    void observe(std::span<const u64> signers) {
        for (usize i = 0; i < members.size(); ++i) {
            if (!seen[i] && std::ranges::binary_search(signers, members[i])) {
                seen[i] = 1;
                ++included;
            }
        }
    }
};
std::pair<u64, usize> membership(Step &step, const Attestation &att, u64 validator) {
    // Committee bits select concatenated ranges. A committee assignment
    // alone is insufficient if its corresponding aggregation bit is clear.
    const auto &cs = step.committees(step.epoch_of(att.data.slot));
    usize offset = 0;
    for (u64 index = 0; index < cs.per_slot; ++index) {
        if (!att.committee_bits.get(index))
            continue;
        auto committee = cs.get(step.s, att.data.slot, index);
        auto at = std::ranges::find(committee, validator);
        if (at != committee.end()) {
            auto pos = usize(at - committee.begin());
            ensure(att.aggregation_bits.get(offset + pos), "missing attester bit");
            return {index, pos};
        }
        offset += committee.size();
    }
    throw Invalid("signer outside selected committees");
}
std::optional<Match> find_vote(Chain &chain, View bytes, u64 validator, u64 slot,
                               const std::optional<Root> &head, const std::optional<Root> &single_root,
                               CommitteeSummary *summary) {
    auto &step = chain.step;
    // Chain::apply has already checked the complete transition, including
    // every XMSS signature in sorted validator-index order and the post-root.
    const auto block = decode<SignedBeaconBlock>(step.s, bytes);
    std::optional<Match> first;
    for (const auto &att : block.message.body.attestations) {
        if (att.data.slot != slot || (head && att.data.beacon_block_root != *head))
            continue;
        const auto signers = step.attesters(att);
        if (summary)
            summary->observe(signers);
        if (first)
            continue;
        auto signer = std::lower_bound(signers.begin(), signers.end(), validator);
        if (signer == signers.end() || *signer != validator)
            continue;
        const auto [committee, position] = membership(step, att, validator);
        const auto signature_index = usize(signer - signers.begin());
        if (single_root) {
            ensure(att.pq_signatures.size() == signers.size(), "wrong number of signatures");
            const SingleAttestation single{.committee_index = committee,
                                           .attester_index = validator,
                                           .data = att.data,
                                           .pq_signature = att.pq_signatures.at(signature_index)};
            if (hash_tree_root(step.s, single) != *single_root)
                continue;
        }
        first = Match{step.state.slot,
                      committee,
                      position,
                      signature_index,
                      chain.head,
                      att.data.beacon_block_root,
                      hash_tree_root(step.s, att.data)};
        if (!summary)
            break;
    }
    return first;
}
void check_duty(Step &step, u64 slot, u64 id, const PqPubkey &pubkey, CommitteeSummary *summary) {
    const auto &state = step.state;
    ensure(state.slot == slot, "wrong attestation state slot");
    ensure(id < state.validators.size() && pubkey == state.validators[id].pq().pq_pubkey,
           "validator key mismatch at attestation slot");
    const auto &committees = step.committees(step.epoch_of(slot));
    for (u64 i = 0; i < committees.per_slot; ++i) {
        const auto members = committees.get(step.s, slot, i);
        auto at = std::ranges::find(members, id);
        if (at != members.end()) {
            if (summary) {
                summary->committee = i;
                summary->position = usize(at - members.begin());
                summary->members.assign(members.begin(), members.end());
                summary->seen.resize(members.size());
            }
            return;
        }
    }
    throw Invalid("validator is not assigned at the attestation slot");
}
// Each Izar attesting set is fixed for the epoch. An authenticated descendant
// can therefore establish a duty even if the first block of its epoch was late.
// Do not infer a schedule if a whole epoch has no observed block.
struct EpochRecord {
    u64 epoch, last;
    std::optional<u64> slot;
    std::optional<Match> vote;
};
void history(Chain &chain, const std::vector<fs::path> &paths, u64 id, const PqPubkey &pubkey,
             const Root &tip) {
    auto &step = chain.step;
    const auto &state = step.state;
    const auto first = state.slot;
    ensure(first == step.start_of(step.current_epoch()), "history requires an epoch boundary state");
    std::vector<EpochRecord> rows;
    auto schedule = [&] {
        ensure(id < state.validators.size() && state.validators[id].pq().pq_pubkey == pubkey,
               "validator key mismatch in history");
        const auto epoch = step.current_epoch();
        ensure(rows.empty() || epoch == add(rows.back().epoch, 1), "missing full epoch in history");
        auto &row = rows.emplace_back(EpochRecord{epoch, step.start_of(add(epoch, 2)) - 1, {}, {}});
        const auto &cs = step.committees(epoch);
        for (u64 slot = step.start_of(epoch); slot < step.start_of(epoch + 1); ++slot) {
            for (u64 i = 0; i < cs.per_slot; ++i) {
                auto group = cs.get(step.s, slot, i);
                if (std::ranges::find(group, id) == group.end())
                    continue;
                ensure(!row.slot, "duplicate attester duty in history");
                row.slot = slot;
            }
        }
    };
    schedule();
    for (const auto &path : paths) {
        const auto bytes = read_file(path);
        chain.apply(bytes);
        if (step.current_epoch() != rows.back().epoch)
            schedule();
        // Only current and previous target epochs are eligible for inclusion.
        for (auto it = rows.rbegin(); it != rows.rend() && it->last >= state.slot; ++it) {
            if (it->slot && state.slot > *it->slot && !it->vote)
                it->vote = find_vote(chain, bytes, id, *it->slot, {}, {}, nullptr);
        }
    }
    chain.finish();
    ensure(chain.head == tip, "terminal root mismatch");
    ensure(state.validators.at(id).pq().pq_pubkey == pubkey, "validator key mismatch in history");
    // No output until all signed transitions and the terminal commitment pass.
    std::cout << "history validator " << id << " from " << first << " through " << state.slot << " tip "
              << hex(chain.head) << " blocks " << chain.blocks << " envelopes "
              << chain.verified_envelopes << '\n';
    for (const auto &row : rows) {
        std::cout << "epoch " << row.epoch;
        if (!row.slot) {
            std::cout << " unassigned\n";
            continue;
        }
        std::cout << " vote_slot " << *row.slot << " last_eligible_slot " << row.last;
        if (row.vote)
            std::cout << " included " << row.vote->slot << " block_root " << hex(row.vote->included_in)
                      << " data_root " << hex(row.vote->data_root);
        else if (state.slot >= row.last)
            std::cout << " absent";
        else
            std::cout << (state.slot < *row.slot ? " upcoming" : " pending");
        std::cout << '\n';
    }
}
void run(int argc, char **argv) {
    ensure(argc >= 7, usage);
    auto anchor = read_root(argv[3]);
    const bool all_epochs = std::string_view(argv[5]) == "--history";
    const auto id = decimal(argv[4]);
    const u64 slot = all_epochs ? 0 : decimal(argv[5]);
    std::optional<Root> head, tip, genesis, single_root;
    std::optional<PqPubkey> pubkey;
    std::optional<u64> anchor_slot;
    std::optional<CommitteeSummary> summary;
    bool audit = false;
    Options opts;
    opts.quiet = true;
    std::vector<fs::path> paths;
    for (int i = 6; i < argc; ++i) {
        std::string_view arg(argv[i]);
        auto parse_root = [&](std::optional<Root> &value) {
            ensure(!value && ++i < argc, "missing or repeated root");
            value = read_root(argv[i]);
        };
        if (arg == "--audit-window") {
            ensure(!audit, "repeated --audit-window");
            audit = true;
        } else if (arg == "--committee-summary") {
            ensure(!summary, "repeated --committee-summary");
            summary.emplace();
        } else if (arg == "--anchor-slot") {
            ensure(!anchor_slot && ++i < argc, "missing or repeated --anchor-slot");
            anchor_slot = decimal(argv[i]);
        } else if (arg == "--vote-head")
            parse_root(head);
        else if (arg == "--single-root")
            parse_root(single_root);
        else if (arg == "--tip")
            parse_root(tip);
        else if (arg == "--genesis-root")
            parse_root(genesis);
        else if (arg == "--pubkey") {
            ensure(!pubkey && ++i < argc, "missing or repeated public key");
            std::string_view value(argv[i]);
            ensure(value.size() == 82 && value.starts_with("0x"), "expected a 40-byte 0x key");
            auto bytes = unhex(value);
            std::ranges::copy(bytes, pubkey.emplace().begin());
        } else if (arg == "--payload-dir") {
            ensure(opts.envelopes.empty() && ++i < argc && *argv[i], "invalid envelope directory");
            opts.envelopes = argv[i];
        } else {
            ensure(!arg.starts_with("-"), "unknown option");
            paths.emplace_back(arg);
        }
    }
    ensure(!paths.empty(), "expected at least one signed block");
    ensure(!anchor_slot || audit, "--anchor-slot requires --audit-window");
    ensure(!summary || audit, "--committee-summary requires --audit-window");
    auto *coverage = summary ? &*summary : nullptr;
    ensure(!audit || (tip && pubkey && !head && !single_root),
           "window audit requires --tip and --pubkey without vote filters");
    auto spec = read_network(text(argv[1]));
    auto state = load_state(spec, read_file(argv[2]));
    ensure(spec.fork == Fork::Izar &&
               (all_epochs || spec.fork_at(slot / spec.slots_per_epoch) == Fork::Izar),
           "expected Izar parent and vote");
    Chain chain(spec, state, opts);
    ensure(chain.root == anchor, "trusted parent state root mismatch");
    ensure(!genesis || *genesis == state.genesis_validators_root, "genesis validators root mismatch");
    if (all_epochs) {
        ensure(tip && genesis && pubkey && !head && !single_root && !audit,
               "history requires --tip, --genesis-root and --pubkey without filters or window audit");
        return history(chain, paths, id, *pubkey, *tip);
    }
    if (state.slot == slot && head)
        ensure(chain.head == *head, "voted head differs from checkpoint");
    u64 last = 0;
    bool checked_duty = false;
    if (audit) {
        if (anchor_slot) {
            ensure(*anchor_slot <= slot && slot - *anchor_slot <= spec.slots_per_epoch,
                   "window anchor must be within one epoch before the attestation slot");
            ensure(state.slot == *anchor_slot && state.latest_block_header.slot == state.slot &&
                       state.latest_block_header.state_root == Root{},
                   "expected post-block state at window anchor");
        } else
            ensure(state.slot == slot, "window audit must start at the attestation slot");
        if (state.slot == slot) {
            check_duty(chain.step, slot, id, *pubkey, coverage);
            checked_duty = true;
        }
        const auto epoch = slot / spec.slots_per_epoch;
        // Izar accepts only current and previous epoch targets. The first
        // signed descendant after the window can close it across skipped slots.
        last = multiply(add(epoch, 2), spec.slots_per_epoch) - 1;
    }
    std::optional<Match> match;
    for (const auto &path : paths) {
        auto bytes = read_file(path);
        // The untrusted slot is only a hint to keep the previous snapshot.
        // Never advance the main chain past an outstanding parent envelope.
        std::optional<BeaconState> before_gap;
        if (audit && !checked_duty && read_slot(bytes, offset_at(bytes, 0)) > slot)
            before_gap.emplace(state);
        chain.apply(bytes);
        if (audit && !checked_duty && state.slot >= slot) {
            if (state.slot == slot)
                check_duty(chain.step, slot, id, *pubkey, coverage);
            else {
                // The signed child authenticates the gap and commits to each
                // intervening state root. Recreate the exact duty snapshot,
                // including any epoch transition, before examining its votes.
                ensure(before_gap && state.slot - slot <= spec.slots_per_historical_root,
                       "missed attestation slot outside state history");
                Shared cache;
                Step duty(spec, *before_gap, cache);
                duty.process_slots(slot);
                ensure(duty.state_root() == state.state_roots[slot % spec.slots_per_historical_root],
                       "missed attestation state root mismatch");
                check_duty(duty, slot, id, *pubkey, coverage);
            }
            checked_duty = true;
        }
        if (state.slot > slot && (!audit || state.slot <= last) && (!match || coverage)) {
            auto found = find_vote(chain, bytes, id, slot, head, single_root, coverage);
            if (!match)
                match = found;
        }
    }
    // A later failure must suppress evidence from an unverified prefix.
    chain.finish();
    ensure(!tip || *tip == chain.head, "terminal root mismatch");
    ensure(id < state.validators.size(), "unknown validator");
    ensure(!pubkey || *pubkey == state.validators[id].pq().pq_pubkey, "validator key mismatch");
    if (audit) {
        ensure(checked_duty && state.slot >= last, "incomplete attestation window");
        if (summary)
            ensure(summary->position < summary->seen.size() &&
                       bool(summary->seen[summary->position]) == bool(match),
                   "committee summary disagrees with vote evidence");
        std::cout << "window_included " << (match ? "true" : "false") << " validator " << id
                  << " vote_slot " << slot << " last_eligible_slot " << last << " through " << state.slot
                  << " tip " << hex(chain.head) << " blocks " << chain.blocks << '\n';
        if (summary)
            std::cout << "committee_summary " << summary->committee << " position " << summary->position
                      << " assigned " << summary->members.size() << " included " << summary->included
                      << " absent " << summary->members.size() - summary->included << '\n';
        if (!match)
            return;
    }
    ensure(match.has_value(), "no matching vote in supplied blocks");
    std::cout << "validator " << id << " vote_slot " << slot << " voted_head " << hex(match->voted_head)
              << " data_root " << hex(match->data_root) << " committee " << match->committee
              << " position " << match->position << " signature_index " << match->signature_index;
    if (single_root)
        std::cout << " single_root " << hex(*single_root);
    std::cout << "\ninclusion_slot " << match->slot << " block_root " << hex(match->included_in)
              << " tip " << hex(chain.head) << " blocks " << chain.blocks << " envelopes "
              << chain.verified_envelopes << '\n';
}
} // namespace
int main(int argc, char **argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return 0;
    }
    try {
        run(argc, argv);
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "inclusion: " << e.what() << '\n';
        return 1;
    }
}
