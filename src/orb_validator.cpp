// SPDX-License-Identifier: GPL-3.0-only
// Single-validator attester for the public orb-devnet-1 Izar test network.
// The public Beacon API is the trusted source for the head and its state.
#include "cl/beacon_http.hpp"
#include "cl/execution.hpp"
#include "cl/node.hpp"
#include "cl/keystore.hpp"
#include "cl/journal.hpp"
#include "cl/orb_deposit.hpp"
#include "cl/orb_watch.hpp"
#include "cl/attester.hpp"
#include <json.hpp>
#include <chrono>
#include <charconv>
#include <iostream>
#include <future>
#include <map>
#include <thread>
using namespace cl;
namespace {
using J = nlohmann::json;
using std::string;
using std::to_string;
constexpr u64 launch = 1798466460, chain_id = 708091751;
const string endpoint = "https://beacon.orb-devnet-1.ethpandaops.io/eth/";
const Root genesis = chunk(unhex("18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3"));
const auto deposit_contract = unhex("00000000219ab540356cbb839cbe05303d7705fa");
u64 now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}
u64 clock_slot() {
    return subtract(now_ms(), launch * 1000) / 12000;
}
u64 number(const J &v) {
    const auto &value = v.get_ref<const string &>();
    u64 out = 0;
    auto [end, err] = std::from_chars(value.data(), value.data() + value.size(), out);
    ensure(err == std::errc{} && end == value.data() + value.size() && value == to_string(out),
           "bad decimal field");
    return out;
}
Root root(const J &v) {
    auto b = unhex(v.get<string>());
    ensure(b.size() == 32, "bad root length");
    return chunk(b);
}
using orb::Unavailable;
void wait_until_ms(u64 deadline) {
    auto now = now_ms();
    if (now < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(deadline - now));
}
long remaining(u64 deadline) {
    auto now = now_ms();
    if (now >= deadline)
        throw Unavailable("request deadline elapsed");
    return long(std::min<u64>(deadline - now, 45000));
}
struct Beacon {
    fs::path fixture;
    u64 deadline = UINT64_MAX;
    Buffer get(const string &file, const string &path, bool binary = false,
               const string &body = {}) const {
        if (!fixture.empty()) {
            ensure(!file.empty(), "fixture may not issue requests");
            return read_file(fixture / file);
        }
        try {
            auto bytes = beacon_query(endpoint + path, binary, body, remaining(deadline));
            if (bytes.empty())
                throw Unavailable("missing beacon data");
            return bytes;
        } catch (const std::runtime_error &e) {
            throw Unavailable(e.what());
        }
    }
    J json(const string &file, const string &path, const string &body = {}) const {
        return J::parse(get(file, path, false, body));
    }
    void network(const Spec &s) const {
        ensure(s.deposit_chain_id == chain_id &&
                   s.version(Fork::Izar) == Bytes<4>{0xa0, 0x88, 0x22, 0x95} &&
                   s.start_of(Fork::Izar) == 0 && s.slots_per_epoch == 32 &&
                   s.slot_duration_ms == 12000 && s.attestation_due_bps_gloas == 2500 &&
                   s.aggregate_due_bps_gloas == 5000 &&
                   s.version(Fork::Phase0) == Bytes<4>{0x10, 0x88, 0x22, 0x95} &&
                   std::ranges::equal(s.deposit_contract_address, deposit_contract),
               "expected Orb devnet 1 config");
        auto g = json("genesis.json", "v1/beacon/genesis").at("data");
        ensure(number(g.at("genesis_time")) == launch &&
                   root(g.at("genesis_validators_root")) == genesis &&
                   g.at("genesis_fork_version") == hex(s.version(Fork::Phase0)),
               "wrong genesis");
        auto c = json("contract.json", "v1/config/deposit_contract").at("data");
        ensure(number(c.at("chain_id")) == chain_id &&
                   unhex(c.at("address").get<string>()) == deposit_contract,
               "wrong deposit network");
    }
    enum class Read { Parent, Child, Confirm };
    BeaconBlockHeader header(const Spec &s, Read read = Read::Parent) const {
        const bool confirm = read == Read::Confirm, child = read == Read::Child;
        auto sync = json(confirm ? "confirm-sync.json" : child ? "child-sync.json" : "sync.json",
                         "v1/node/syncing").at("data");
        if (sync.at("is_syncing") != false || sync.at("is_optimistic") != false ||
            sync.at("el_offline") != false || number(sync.at("sync_distance")) > 2)
            throw Unavailable("node not ready");
        auto res = json(confirm ? "confirm.json" : child ? "child.json" : "head.json",
                        "v1/beacon/headers/head");
        auto &h = res.at("data");
        ensure(res.at("execution_optimistic") == false && h.at("canonical") == true, "unsafe head");
        auto &m = h.at("header").at("message");
        auto slot = number(m.at("slot")), latest = number(sync.at("head_slot"));
        if (confirm && latest != slot)
            throw Unavailable("inconsistent final attestation head");
        ensure(slot <= saturating_add(latest, 2) && latest <= saturating_add(slot, 2),
               "head disagreement");
        if (fixture.empty()) {
            auto current = clock_slot();
            if (slot > current || current - slot > 2)
                throw Unavailable("stale or future head");
        }
        BeaconBlockHeader header{slot, number(m.at("proposer_index")), root(m.at("parent_root")),
                                 root(m.at("state_root")), root(m.at("body_root"))};
        ensure(hash_tree_root(s, header) == root(h.at("root")), "wrong head root");
        return header;
    }
    BeaconState head(Spec &s) const {
        auto h = header(s);
        auto slot = h.slot;
        auto state = load_state(s, get("state.ssz", "v2/debug/beacon/states/" + to_string(slot), true));
        ensure(s.fork == Fork::Izar && state.slot == slot && state.genesis_time == launch &&
                   state.genesis_validators_root == genesis,
               "wrong Orb state");
        auto state_root = hash_tree_root(s, state);
        ensure(state_root == h.state_root && latest_root(s, state, state_root) == hash_tree_root(s, h),
               "inconsistent head state");
        return state;
    }
};
using orb::Duty;
using Duties = std::map<u64, Duty>;
Duties compare_duties(const Beacon &node, Step &step, const std::vector<u64> &ids, u64 e) {
    const auto &cs = step.committees(e);
    J request = J::array();
    for (auto i : ids)
        request.push_back(to_string(i));
    Duties duties;
    for (u64 slot = step.start_of(e); slot < step.start_of(e + 1); ++slot) {
        for (u64 committee = 0; committee < cs.per_slot; ++committee) {
            auto list = cs.get(step.s, slot, committee);
            for (usize pos = 0; pos < list.size(); ++pos) {
                auto id = list[pos];
                if (std::binary_search(ids.begin(), ids.end(), id))
                    ensure(duties.emplace(id, Duty{slot, id, committee, cs.per_slot, pos, list.size()})
                               .second,
                           "duplicate local duty");
            }
        }
    }
    auto response =
        node.json("duties.json", "v1/validator/duties/attester/" + to_string(e), request.dump());
    ensure(response.at("execution_optimistic") == false &&
               root(response.at("dependent_root")) == cs.decision,
           "inconsistent attester duty anchor");
    auto &rows = response.at("data");
    ensure(rows.is_array() && rows.size() == duties.size(), "attester count mismatch");
    auto remaining = duties;
    for (auto &row : rows) {
        auto id = number(row.at("validator_index"));
        auto expected = remaining.at(id);
        auto &pub = step.state.validators.at(id).pq().pq_pubkey;
        ensure(row.at("pubkey") == hex(pub) && number(row.at("committee_index")) == expected.committee &&
                   number(row.at("committee_length")) == expected.length &&
                   number(row.at("committees_at_slot")) == expected.count &&
                   number(row.at("validator_committee_index")) == expected.position &&
                   number(row.at("slot")) == expected.slot,
               "attester assignment mismatch");
        remaining.erase(id);
    }
    std::cout << "head " << step.state.slot << " epoch " << e << " validators " << ids.size()
              << " matched_duties " << duties.size() << std::endl;
    return duties;
}
usize compare_committees(const Beacon &node, Step &step, u64 epoch) {
    const auto start = step.start_of(epoch);
    const auto &cs = step.committees(epoch);
    const auto count = step.s.slots_per_epoch;
    const auto lists = node.json("committees.json", "v1/beacon/states/" + to_string(step.state.slot) +
                                                        "/committees?epoch=" + to_string(epoch));
    auto &rows = lists.at("data");
    ensure(lists.at("execution_optimistic") == false && rows.is_array() &&
               rows.size() == count * cs.per_slot,
           "unexpected committee count");
    std::vector<bool> visited(rows.size());
    usize checked = 0;
    for (auto &row : rows) {
        auto slot = number(row.at("slot")), index = number(row.at("index"));
        ensure(slot >= start && slot < start + count && index < cs.per_slot, "committee coordinates");
        auto pos = (slot - start) * cs.per_slot + index;
        ensure(!visited.at(pos), "duplicate committee");
        visited[pos] = true;
        auto members = cs.get(step.s, slot, index);
        const auto &reported = row.at("validators");
        ensure(reported.is_array() && reported.size() == members.size(), "wrong committee size");
        for (usize j = 0; j < members.size(); ++j)
            ensure(number(reported.at(j)) == members[j], "wrong committee member");
        checked += members.size();
    }
    return checked;
}
void compare_epoch(const Beacon &node, Step &step) {
    const auto epoch = step.current_epoch(), start = step.start_of(epoch);
    const auto count = step.s.slots_per_epoch;
    const auto checked = compare_committees(node, step, epoch);
    const auto proposers =
        node.json("proposers.json", "v1/validator/duties/proposer/" + to_string(epoch));
    auto &duties = proposers.at("data");
    ensure(start && proposers.at("execution_optimistic") == false && duties.is_array() &&
               duties.size() == count &&
               root(proposers.at("dependent_root")) == step.block_root_at(start - 1),
           "unexpected proposer duties");
    std::vector<bool> visited(count);
    for (auto &d : duties) {
        auto slot = number(d.at("slot")), index = number(d.at("validator_index"));
        ensure(slot >= start && slot < start + count && !visited.at(slot - start),
               "wrong proposer slot");
        visited[slot - start] = true;
        ensure(step.proposer_at(slot) == index &&
                   d.at("pubkey") == hex(step.state.validators.at(index).pq().pq_pubkey),
               "wrong proposer");
    }
    std::cout << "committees " << count * step.committees(epoch).per_slot << " members " << checked
              << " proposers " << duties.size() << std::endl;
}
// A public, read-only schedule. This intentionally does not consult a
// keystore, acquire a signing lock or request a signing root from a server.
void schedule(const Beacon &node, Spec s, u64 index) {
    node.network(s);
    auto state = node.head(s);
    Shared cache;
    Step step(s, state, cache);
    ensure(index < state.validators.size(), "unknown validator index");
    const auto &v = state.validators.at(index);
    const auto epoch = step.current_epoch();
    auto known = [](u64 e) -> J { return e == FAR_FUTURE ? J(nullptr) : J(e); };
    auto selection = [&](u64 e) {
        const auto &set = step.attesting_set(e);
        J member = nullptr;
        if (std::ranges::find(set.core, index) != set.core.end())
            member = "core";
        else if (std::binary_search(set.orbit.begin(), set.orbit.end(), index))
            member = "orbit";
        return J{{"member", member},
                 {"core_size", set.core.size()},
                 {"orbit_size", set.orbit.size()},
                 {"orbit_candidate_count", set.orbit_candidate_count}};
    };
    J result{
        {"head_slot", state.slot},
        {"state_root", hex(step.state_root())},
        {"validator_index", index},
        {"pubkey", hex(v.pq().pq_pubkey)},
        {"balance_gwei", u64(state.balances.at(index))},
        {"activation_eligibility_epoch", known(v.activation_eligibility_epoch)},
        {"activation_epoch", known(v.activation_epoch)},
        {"exit_epoch", known(v.exit_epoch)},
        {"finalized_epoch", state.finalized_checkpoint.epoch},
        {"slashed", v.slashed},
        {"epochs", J::array()},
    };
    // These are flags in the checked head state. A missing flag on an
    // active epoch can still change when more attestations are included.
    result["participation"] = J::array();
    auto participation = [&](u64 e, u8 flags) {
        result["participation"].push_back({
            {"epoch", e},
            {"selection", selection(e)},
            {"flags", flags},
            {"timely_source", bool(flags & (1u << TIMELY_SOURCE))},
            {"timely_target", bool(flags & (1u << TIMELY_TARGET))},
            {"timely_head", bool(flags & (1u << TIMELY_HEAD))},
        });
    };
    if (epoch)
        participation(epoch - 1, state.previous_epoch_participation.at(index));
    participation(epoch, state.current_epoch_participation.at(index));
    if (v.activation_epoch != FAR_FUTURE)
        result["activation_time"] = add(launch, multiply(12, step.start_of(v.activation_epoch)));
    for (auto e : {epoch, add(epoch, 1)}) {
        const auto &cs = step.committees(e);
        J row{{"epoch", e},
              {"active", is_active(v, e)},
              {"selection", selection(e)},
              {"decision_root", hex(cs.decision)},
              {"attestation", nullptr},
              {"proposer_slots", J::array()},
              {"ptc", J::array()}};
        for (u64 slot = step.start_of(e); slot < step.start_of(e + 1); ++slot) {
            if (step.proposer_at(slot) == index)
                row["proposer_slots"].push_back(slot);
            const auto &ptc = step.ptc(slot);
            for (usize seat = 0; seat < ptc.size(); ++seat)
                if (ptc[seat] == index)
                    row["ptc"].push_back({{"slot", slot}, {"seat", seat}});
            for (u64 i = 0; i < cs.per_slot; ++i) {
                auto committee = cs.get(s, slot, i);
                auto at = std::ranges::find(committee, index);
                if (at == committee.end())
                    continue;
                ensure(row["attestation"].is_null(), "duplicate attester assignment");
                row["attestation"] = {{"slot", slot},
                                      {"committee_index", i},
                                      {"committee_length", committee.size()},
                                      {"committees_at_slot", cs.per_slot},
                                      {"validator_committee_index", usize(at - committee.begin())}};
            }
        }
        ensure(row["attestation"].is_null() == row["selection"]["member"].is_null(),
               "attesting set and committee disagree");
        result["epochs"].push_back(std::move(row));
    }
    std::cout << result.dump() << '\n';
}

void audit(const Beacon &node, Spec s) {
    node.network(s);
    auto state = node.head(s);
    Shared cache;
    Step step(s, state, cache);
    std::vector<u64> ids;
    for (u64 i = 0; i < 128; ++i)
        ids.push_back(i);
    (void)compare_duties(node, step, ids, step.current_epoch());
    compare_epoch(node, step);
}
// Exercise the validator's lookahead without loading a local identity. The
// next attester decision must predate the start of the current epoch.
void audit_next(const Beacon &node, Spec s) {
    node.network(s);
    auto state = node.head(s);
    Shared cache;
    Step step(s, state, cache);
    const auto current = step.current_epoch(), epoch = add(current, 1);
    const auto start = step.start_of(current);
    ensure(start && s.min_seed_lookahead == 1, "expected Orb duty lookahead");
    const auto &cs = step.committees(epoch);
    ensure(cs.decision == step.block_root_at(start - 1), "wrong next-epoch decision root");
    const auto checked = compare_committees(node, step, epoch);
    auto ids = cs.members;
    std::sort(ids.begin(), ids.end());
    ensure(!ids.empty() && checked == ids.size() &&
               std::adjacent_find(ids.begin(), ids.end()) == ids.end(),
           "invalid next-epoch committee membership");
    auto duties = compare_duties(node, step, ids, epoch);
    ensure(duties.size() == ids.size(), "incomplete next-epoch assignments");
    std::cout << "verified next epoch " << epoch << " committees " << cs.per_slot * s.slots_per_epoch
              << " members " << checked << " dependent_root " << hex(cs.decision) << std::endl;
}
// A seat can repeat within a slot. The state API exposes the ordered seats,
// while the validator API returns one duty per participating validator.
void audit_ptc(const Beacon &node, Spec s) {
    node.network(s);
    auto state = node.head(s);
    Shared cache;
    Step step(s, state, cache);
    auto epoch = step.current_epoch(), start = step.start_of(epoch);
    auto count = s.slots_per_epoch;
    ensure(s.ptc_seats() == 32 && s.min_seed_lookahead == 1, "expected Orb PTC parameters");

    // The next epoch's PTC was selected using the current effective balances.
    // Earlier windows may have been selected before an intervening update.
    auto next = step.find_ptcs(epoch + 1);
    ensure(next.size() == count, "bad PTC window length");
    for (usize i = 0; i < next.size(); ++i)
        ensure(next[i] == step.ptc(start + count + i), "next PTC window mismatch");

    const auto &cs = step.committees(epoch);
    std::map<u64, u64> assignments;
    for (u64 slot = start; slot < start + count; ++slot) {
        auto &ptc = step.ptc(slot);
        auto eligible = step.slot_committee(slot);
        ensure(ptc.size() == s.ptc_seats(), "wrong PTC size");
        for (u64 id : ptc) {
            ensure(id < state.validators.size() && std::ranges::find(eligible, id) != eligible.end(),
                   "ineligible PTC member");
            auto [entry, inserted] = assignments.emplace(id, slot);
            ensure(inserted || entry->second == slot, "conflicting PTC slots");
        }
    }
    auto slot = to_string(state.slot);
    auto seats = node.json("ptc.json", "v1/beacon/states/" + slot + "/ptc?slot=" + slot);
    auto &row = seats.at("data");
    auto &ids = row.at("validators");
    auto &ptc = step.ptc(state.slot);
    ensure(seats.at("execution_optimistic") == false && number(row.at("slot")) == state.slot &&
               ids.is_array() && ids.size() == ptc.size(),
           "unexpected slot PTC");
    for (usize i = 0; i < ptc.size(); ++i)
        ensure(number(ids.at(i)) == ptc.at(i), "wrong PTC seat");

    auto candidates = cs.members;
    std::sort(candidates.begin(), candidates.end());
    ensure(std::adjacent_find(candidates.begin(), candidates.end()) == candidates.end(),
           "repeated PTC candidate");
    J request = J::array();
    for (auto id : candidates)
        request.push_back(to_string(id));
    auto res =
        node.json("ptc-duties.json", "v1/validator/duties/ptc/" + to_string(epoch), request.dump());
    auto &rows = res.at("data");
    ensure(res.at("execution_optimistic") == false && root(res.at("dependent_root")) == cs.decision &&
               rows.is_array() && rows.size() == assignments.size(),
           "unexpected PTC duties");
    for (const auto &d : rows) {
        auto id = number(d.at("validator_index"));
        auto match = assignments.find(id);
        ensure(match != assignments.end() && match->second == number(d.at("slot")) &&
                   d.at("pubkey") == hex(state.validators.at(id).pq().pq_pubkey),
               "PTC duty mismatch");
        assignments.erase(match);
    }
    ensure(assignments.empty(), "missing PTC duty");
    std::cout << "verified PTC epoch " << epoch << " candidates " << candidates.size() << " duties "
              << rows.size() << " next_epoch_seats " << next.size() * s.ptc_seats() << " slot " << slot
              << " members " << ids.dump() << std::endl;
}
Address address_from(const fs::path &dir) {
    auto value = text(dir / "address");
    if (value.ends_with('\n'))
        value.pop_back();
    auto bytes = unhex(value);
    Address address{};
    ensure(bytes.size() == address.size(), "expected a funding address");
    std::copy(bytes.begin(), bytes.end(), address.begin());
    ensure(address != Address{}, "zero withdrawal address");
    return address;
}
Checkpoint checkpoint(const J &j) {
    return {number(j.at("epoch")), root(j.at("root"))};
}
// A public endpoint can still be voting on the parent while its latest
// block endpoint already serves the child. Discard such a response before
// accessing any signing state. Never change the chosen block to match it.
struct StaleVote : Unavailable {
    using Unavailable::Unavailable;
};
void validate_vote(Step &step, const Duty &duty, const AttestationData &data,
                   const std::optional<FullAttestationHead> &full) {
    auto &state = step.state;
    auto epoch = step.epoch_of(duty.slot);
    ensure(state.slot == duty.slot, "wrong replay slot for duty");
    if (data.slot != duty.slot)
        throw StaleVote("attestation response has wrong slot");
    if (data.target.epoch != epoch)
        throw StaleVote("attestation response has wrong target epoch");
    if (data.index != u64(full.has_value()))
        throw StaleVote(full ? "expected Full payload status for earlier head"
                             : "nonzero payload index for same-slot attestation");
    auto head = latest_root(step.s, state, step.state_root());
    ensure(full ? full->root == head && full->slot == state.latest_block_header.slot &&
                      full->slot < duty.slot && duty.slot - full->slot <= 2
                : state.latest_block_header.slot == duty.slot,
           "unexpected attestation head slot");
    if (data.beacon_block_root != head)
        throw StaleVote("attestation does not match current head");
    if (data.source != state.current_justified_checkpoint || data.source.epoch > epoch)
        throw Unavailable("wrong justified source");
    auto start = step.start_of(epoch);
    auto target = start == data.slot ? head : step.block_root_at(start);
    if (target != data.target.root)
        throw Unavailable("wrong attestation target root");
    auto &cs = step.committees(epoch);
    auto members = cs.get(step.s, duty.slot, duty.committee);
    ensure(duty.count == cs.per_slot && members.size() == duty.length &&
               duty.position < members.size() && members[duty.position] == duty.index,
           "attestation committee changed");
}
void verify_key(const BeaconState &state, u64 index, const ValidatorKey &key,
                const Address &withdrawal) {
    auto &v = state.validators.at(index);
    ensure(!v.slashed && v.pq().pq_pubkey == key.public_key && v.pq().vrf_root == key.vrf_root &&
               v.pq().execution_address == withdrawal,
           "validator identity mismatch");
}
// The node supplies fork choice and execution validity. An envelope alone
// cannot select a Full head. Require the node's matching attestation data
// and an unchanged canonical head after verification as well.
struct PreparedVote {
    SingleAttestation vote;
    std::optional<FullAttestationHead> full;
};
PreparedVote prepare_vote(Beacon node, Spec s, u64 slot, std::optional<Duty> assigned,
                          BeaconState &state, std::optional<u64> fixture_index = {}) {
    const bool live = node.fixture.empty();
    ensure(!fixture_index || (!live && !assigned), "expected an unsigned duty fixture");
    auto start = launch * 1000 + slot * 12000;
    if (live) {
        wait_until_ms(start - 9500);
        node.deadline = start + 6000;
    }
    state = node.head(s);
    if (!live && !fixture_index)
        slot = state.slot + 1;
    if (state.slot >= slot || slot - state.slot > 3)
        throw Unavailable("no recent parent state");
    Options opts;
    opts.quiet = true;
    Chain chain(s, state, opts);
    if (live)
        wait_until_ms(start + 1000);
    auto h = node.header(s, Beacon::Read::Child);
    while (live && h.slot < slot && now_ms() < start + 3000) {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        h = node.header(s, Beacon::Read::Child);
    }
    const auto selected = hash_tree_root(s, h);
    const bool older = h.slot < slot;
    if (older) {
        // Orb has a three-second Gloas attestation deadline. Do not treat
        // a missing HTTP response or an early head read as a skipped slot.
        if (h.slot != state.slot || slot - h.slot > 2 || selected != chain.head ||
            (live && (clock_slot() != slot || now_ms() < start + 3000)))
            throw Unavailable("unconfirmed earlier attestation head");
    } else if (h.slot != slot || h.parent_root != chain.head)
        throw Unavailable("changed attestation parent");
    // Since Gloas the node sets the payload index. The assigned committee
    // goes on the SingleAttestation, not in this request.
    const auto route = "v1/validator/attestation_data?slot=" + to_string(slot);
    auto request_vote = [&](const string &file) -> AttestationData {
        try {
            auto response = node.json(file, route);
            if (response.contains("execution_optimistic") && response.at("execution_optimistic") != false)
                throw Unavailable("optimistic attestation response");
            auto &row = response.at("data");
            return {number(row.at("slot")), number(row.at("index")), root(row.at("beacon_block_root")),
                    checkpoint(row.at("source")), checkpoint(row.at("target"))};
        } catch (const J::exception &) {
            throw Unavailable("malformed attestation JSON");
        } catch (const Invalid &) {
            throw Unavailable("malformed attestation data");
        }
    };
    auto vote = std::async(std::launch::async, request_vote, "attestation.json");
    std::optional<FullAttestationHead> full;
    if (older) {
        const auto &bid = state.latest_execution_payload_bid;
        if (!h.slot || state.latest_block_header.slot != h.slot ||
            state.latest_block_header.state_root != Root{} || bid.slot != h.slot ||
            bid.block_hash == state.latest_block_hash)
            throw Unavailable("earlier head has no pending bid");
        auto raw = node.get("parent-envelope.ssz",
                            "v1/beacon/execution_payload_envelopes/" + hex(selected), true);
        try {
            auto envelope = decode<SignedExecutionPayloadEnvelope>(s, raw);
            auto request = verify_envelope(chain.step, envelope, selected);
            ensure(execution_hash(s, request) == bid.block_hash, "wrong earlier payload hash");
        } catch (const Invalid &) {
            throw Unavailable("invalid earlier execution payload");
        }
        full = FullAttestationHead{h.slot, selected};
        chain.step.process_slots(slot);
    } else {
        auto block = node.get("block.ssz", "v2/beacon/blocks/" + hex(selected), true);
        chain.apply(block, slot);
        ensure(chain.head == selected && chain.root == h.state_root, "wrong attestation block");
    }
    if (fixture_index) {
        const auto epoch = chain.step.current_epoch();
        const auto &cs = chain.step.committees(epoch);
        ensure(*fixture_index < state.validators.size() &&
                   is_active(state.validators.at(*fixture_index), epoch) &&
                   !state.validators.at(*fixture_index).slashed,
               "invalid fixture validator");
        for (u64 i = 0; i < cs.per_slot; ++i) {
            auto members = cs.get(s, slot, i);
            auto at = std::ranges::find(members, *fixture_index);
            if (at == members.end())
                continue;
            ensure(!assigned, "duplicate fixture duty");
            assigned = Duty{slot, *fixture_index, i, cs.per_slot, usize(at - members.begin()),
                            members.size()};
        }
        ensure(assigned.has_value(), "validator has no duty at requested slot");
    } else if (!assigned) {
        const auto &cs = chain.step.committees(chain.step.current_epoch());
        auto members = cs.get(s, slot, 0);
        ensure(!members.empty(), "empty probe committee");
        assigned = Duty{slot, members.front(), 0, cs.per_slot, 0, members.size()};
    }
    auto data = vote.get();
    for (unsigned attempt = 1;; ++attempt) {
        try {
            validate_vote(chain.step, *assigned, data, full);
        } catch (const StaleVote &) {
            // Only refetch public, unsigned data, within the original deadline.
            // A stale response can never advance the signing journal.
            if (attempt >= 3)
                throw;
            auto file = "attestation-" + to_string(attempt + 1) + ".json";
            if (live) {
                if (clock_slot() != slot || remaining(node.deadline) <= 200)
                    throw;
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            } else if (!fs::is_regular_file(node.fixture / file))
                throw;
            data = request_vote(file);
            continue;
        }
        if (full) {
            // The same block root can switch between Full and Empty. Check
            // the trusted node's selection again after the envelope replay.
            auto confirm = std::async(std::launch::async, request_vote, "attestation-confirm.json");
            auto current = node.header(s, Beacon::Read::Confirm);
            if (confirm.get() != data || hash_tree_root(s, current) != selected)
                throw Unavailable("earlier head changed during attestation preparation");
        }
        if (live && (clock_slot() != slot || now_ms() >= node.deadline))
            throw Unavailable("signing window elapsed");
        return {{.committee_index = assigned->committee, .attester_index = assigned->index,
                 .data = data}, full};
    }
}
// This path takes no key directory and cannot reserve a leaf, sign or publish.
void probe(const Beacon &node, Spec s) {
    node.network(s);
    auto slot = clock_slot() + 1;
    if (now_ms() > launch * 1000 + slot * 12000 - 8500)
        ++slot;
    BeaconState state;
    auto prepared = prepare_vote(node, s, slot, {}, state);
    const auto &data = prepared.vote.data;
    std::cout << "verified unsigned vote slot " << data.slot << " head " << hex(data.beacon_block_root)
              << " source " << data.source.epoch << " target " << data.target.epoch;
    if (prepared.full)
        std::cout << " index 1 head_slot " << prepared.full->slot << " data_root "
                  << hex(hash_tree_root(s, data));
    if (node.fixture.empty())
        std::cout << " slot_elapsed_ms " << now_ms() - launch * 1000 - data.slot * 12000;
    std::cout << std::endl;
}
// Historical witnesses only. The signed child fixes the branch retrospectively.
// Neither a missing block response nor an available envelope selects that branch.
void probe_history(Spec s, u64 slot, const Root &post, const fs::path &snapshot, const Root &tip,
                   const fs::path &file, const char *envelope, const std::optional<Root> &expected) {
    ensure(s.checks_signatures && s.deposit_chain_id == chain_id && s.slots_per_epoch == 32 &&
               s.slot_duration_ms == 12000 && s.start_of(Fork::Izar) == 0 &&
               s.version(Fork::Izar) == Bytes<4>{0xa0, 0x88, 0x22, 0x95},
           "expected Orb devnet 1 config");
    auto state = load_state(s, read_file(snapshot));
    ensure(s.fork == Fork::Izar && state.genesis_time == launch &&
               state.genesis_validators_root == genesis,
           "wrong Orb state");
    Shared cache;
    Step step(s, state, cache);
    ensure(step.state_root() == post, "post-state root mismatch");
    const auto parent = state.slot;
    const auto &bid = state.latest_execution_payload_bid;
    ensure(parent && state.latest_block_header.slot == parent &&
               state.latest_block_header.state_root == Root{} && bid.slot == parent &&
               bid.block_hash != state.latest_block_hash,
           "expected post-block state");
    auto head = latest_root(s, state, post);
    auto child = decode<SignedBeaconBlock>(s, read_file(file));
    const auto &block = child.message;
    ensure(block.parent_root == head && hash_tree_root(s, block) == tip, "wrong child or parent root");
    ensure(parent <= slot && slot < block.slot && block.slot - parent <= s.slots_per_epoch,
           "vote outside parent-child interval");
    ensure(s.permits_attester_slashings(block.slot) || block.body.attester_slashings.empty(),
           "block contains disabled attester slashing");
    bool full = block.body.signed_execution_payload_bid.message.parent_block_hash == bid.block_hash;
    ensure(full == bool(envelope), full ? "required parent envelope" : "unselected parent envelope");
    if (full) {
        auto signed_body = decode<SignedExecutionPayloadEnvelope>(s, read_file(envelope));
        auto req = verify_envelope(step, signed_body, head);
        ensure(execution_hash(s, req) == bid.block_hash, "execution block hash mismatch");
    }
    if (slot > parent)
        step.process_slots(slot);
    auto epoch = step.current_epoch(), start = step.start_of(epoch);
    AttestationData data{slot,
                         u64(parent < slot && full),
                         head,
                         state.current_justified_checkpoint,
                         {epoch, parent <= start ? head : step.block_root_at(start)}};
    ensure(data.source.epoch <= epoch && data.target.root != Root{}, "bad vote checkpoint");
    // Validate the proposer, all included attestations and the child state root
    // before reporting a matching duty. Other signed views can be in this block.
    step.apply(child);
    const auto &cs = step.committees(epoch);
    J matches = J::array();
    for (const auto &vote : block.body.attestations) {
        if (vote.data != data)
            continue;
        usize offset = 0;
        for (u64 c = 0; c < cs.per_slot; ++c) {
            if (!vote.committee_bits.get(c))
                continue;
            auto members = cs.get(s, slot, c);
            for (usize pos = 0; pos < members.size(); ++pos)
                if (vote.aggregation_bits.get(offset + pos))
                    matches.push_back(
                        {{"committee_index", c}, {"position", pos}, {"validator_index", members[pos]}});
            offset += members.size();
        }
    }
    ensure(!matches.empty(), "no matching signed attestation in child");
    const auto data_root = hash_tree_root(s, data);
    ensure(!expected || *expected == data_root, "attestation data root mismatch");
    J result{{"slot", slot},
             {"head_slot", parent},
             {"index", data.index},
             {"beacon_block_root", hex(head)},
             {"child_root", hex(tip)},
             {"branch", full ? "full" : "empty"},
             {"data_root", hex(data_root)},
             {"source", {{"epoch", data.source.epoch}, {"root", hex(data.source.root)}}},
             {"target", {{"epoch", epoch}, {"root", hex(data.target.root)}}},
             {"dependent_root", hex(cs.decision)},
             {"matches", std::move(matches)}};
    std::cout << result.dump() << '\n';
}
void publish(const Beacon &node, Spec s, const Duty &duty, const ValidatorKey &key,
             const Address &withdrawal, LeafJournal &journal, View cache) {
    ensure(node.fixture.empty(), "cannot publish from fixtures");
    auto start = launch * 1000 + duty.slot * 12000;
    BeaconState state;
    auto prepared = prepare_vote(node, s, duty.slot, duty, state);
    verify_key(state, duty.index, key, withdrawal);
    ensure(is_active(state.validators.at(duty.index), duty.slot / 32), "no active attester duty");
    if (clock_slot() != duty.slot || now_ms() >= start + 6000)
        throw Unavailable("insufficient signing time");
    auto vote = sign_izar_attestation(s, genesis, prepared.vote, key, journal, cache, prepared.full);
    auto wire = encode(s, vote); // SSZ list of one fixed-size SingleAttestation
    // Preserve a public commitment for independent inclusion checks even
    // when the HTTP response is lost. Never print the signed message.
    std::cout << "signed attestation slot " << duty.slot << " index " << duty.index << " single_root "
              << hex(hash_tree_root(s, vote)) << std::endl;
    // Never retry a signature, even when dispatch timed out.
    if (clock_slot() != duty.slot || now_ms() >= start + 12000) {
        std::cerr << "slot elapsed after signing, reservation spent" << std::endl;
        return;
    }
    try {
        submit_izar_attestation(endpoint + "v2/beacon/pool/attestations", wire,
                                remaining(start + 12000));
        std::cout << "submitted attestation slot " << duty.slot << " index " << duty.index
                  << " slot_elapsed_ms " << saturating_sub(now_ms(), start) << std::endl;
    } catch (const std::runtime_error &e) {
        std::cerr << "submission unconfirmed for slot " << duty.slot
                  << ", reservation spent: " << e.what() << std::endl;
    }
}
void validator(Spec s, const fs::path &home, bool run, std::optional<u64> expected_index) {
    auto key = load_validator_key(home / "keys/orb1.json", home / "secrets/orb1");
    auto cache = read_file(home / "keys/orb1.xmss-cache");
    ensure(cache.size() == 20488 && offset_at(cache, 0) == 0 && offset_at(cache, 4) == 1048575,
           "expected Orb devnet key capacity");
    auto withdrawal = address_from(home);
    auto file = text(home / "deposit.txt");
    if (file.ends_with('\n'))
        file.pop_back();
    auto calldata = unhex(file.substr(file.rfind('\n') + 1));
    check_orb_deposit(calldata, key.public_key, key.vrf_root, withdrawal);
    LeafJournal journal(home / "data", genesis, key.public_key);
    std::cout << "deposit SSZ, keystore and journals verified for " << hex(key.public_key) << std::endl;
    const Beacon node{};
    auto poll = [&](std::optional<u64> last) {
        auto state = node.head(s);
        auto epoch = orb::duty_epoch(state.slot, run, last);
        orb::Schedule schedule{epoch, {}};
        auto count = state.validators.size();
        u64 index = count;
        for (usize i = 0; i < count; ++i) {
            if (state.validators[i].pq().pq_pubkey != key.public_key)
                continue;
            ensure(index == count, "duplicated validator key");
            index = i;
        }
        orb::check_index(expected_index, index, count);
        if (index == count) {
            auto pending =
                std::ranges::any_of(state.pending_deposits.items(), [&](const PendingDeposit &d) {
                    return d.pubkey == as_pubkey(key.public_key);
                });
            std::cout << "slot " << state.slot
                      << (pending ? " deposit pending" : " validator not registered") << std::endl;
        } else {
            verify_key(state, index, key, withdrawal);
            auto &v = state.validators.at(index);
            if (is_active(v, epoch)) {
                Shared shared;
                Step step(s, state, shared);
                auto duties = compare_duties(node, step, {index}, epoch);
                if (duties.contains(index)) {
                    schedule.duty = duties.at(index);
                    std::cout << "attestation assigned " << schedule.duty->slot << std::endl;
                }
            } else {
                ensure(epoch < v.exit_epoch, "validator exited");
                std::cout << "index " << index << " activation epoch " << v.activation_epoch
                          << std::endl;
            }
        }
        return schedule;
    };
    auto attempt = [&](const Duty &d) { publish(node, s, d, key, withdrawal, journal, cache); };
    orb::watch(
        run, launch * 1000, [&] { node.network(s); }, poll, attempt, now_ms, wait_until_ms, std::cerr);
}
} // namespace
int main(int argc, char **argv) {
    try {
        if (argc == 2 && string(argv[1]) == "--help") {
            std::cout << "Orb devnet 1 only\n"
                         "  orb-validator audit|next|ptc|probe CONFIG [--fixture DIR]\n"
                         "  orb-validator probe-duty CONFIG SLOT INDEX --fixture DIR\n"
                         "  orb-validator schedule CONFIG INDEX [--fixture DIR]\n"
                         "  orb-validator probe-history CONFIG SLOT POST_ROOT POST.ssz CHILD_ROOT "
                         "CHILD.ssz [PARENT_ENVELOPE.ssz] [--expect-data-root ROOT]\n"
                         "  orb-validator check|run CONFIG KEY_DIRECTORY [--expected-index INDEX]\n"
                         "Only run can sign and publish. Use the original exclusive journal.\n";
            return 0;
        }
        ensure(argc >= 3, "expected command and config, see --help");
        auto s = read_network(text(argv[2]));
        set_threads(4);
        const string mode = argv[1];
        if (mode == "probe-duty") {
            ensure(argc == 7 && string(argv[5]) == "--fixture" && *argv[6],
                   "expected probe-duty CONFIG SLOT INDEX --fixture DIR");
            const auto slot = number(J(string(argv[3]))), index = number(J(string(argv[4])));
            Beacon node{argv[6]};
            node.network(s);
            BeaconState state;
            auto prepared = prepare_vote(node, s, slot, {}, state, index);
            auto &vote = prepared.vote;
            std::cout << J{{"validator_index", vote.attester_index},
                           {"committee_index", vote.committee_index},
                           {"slot", vote.data.slot},
                           {"head_slot", state.latest_block_header.slot},
                           {"index", vote.data.index},
                           {"data_root", hex(hash_tree_root(s, vote.data))}}.dump() << '\n';
            return 0;
        }
        if (mode == "probe-history") {
            constexpr auto usage =
                "expected probe-history CONFIG SLOT POST_ROOT POST.ssz CHILD_ROOT CHILD.ssz "
                "[PARENT_ENVELOPE.ssz] [--expect-data-root ROOT]";
            ensure(argc >= 8, usage);
            const char *envelope = nullptr;
            std::optional<Root> expected;
            for (int i = 8; i < argc; ++i) {
                const std::string_view arg = argv[i];
                if (arg == "--expect-data-root") {
                    ensure(!expected && ++i < argc, "missing or repeated --expect-data-root");
                    expected = root(argv[i]);
                } else {
                    ensure(!envelope && !arg.empty() && !arg.starts_with("--"), usage);
                    envelope = argv[i];
                }
            }
            probe_history(s, number(J(string(argv[3]))), root(argv[4]), argv[5], root(argv[6]), argv[7],
                          envelope, expected);
            return 0;
        }
        if (mode == "schedule") {
            ensure(argc == 4 || (argc == 6 && string(argv[4]) == "--fixture" && *argv[5]),
                   "expected schedule CONFIG INDEX [--fixture DIR]");
            schedule(Beacon{argc == 6 ? argv[5] : ""}, s, number(J(string(argv[3]))));
            return 0;
        }
        if (mode == "audit" || mode == "next" || mode == "probe" || mode == "ptc") {
            ensure(argc == 3 || (argc == 5 && string(argv[3]) == "--fixture"),
                   "invalid audit arguments");
            auto inspect = mode == "audit"  ? audit
                           : mode == "next" ? audit_next
                           : mode == "ptc"  ? audit_ptc
                                            : probe;
            ensure(argc == 3 || *argv[4], "empty fixture path");
            inspect(Beacon{argc == 5 ? argv[4] : ""}, s);
            return 0;
        }
        ensure((argc == 4 || (argc == 6 && string(argv[4]) == "--expected-index")) &&
                   (mode == "check" || mode == "run"),
               "expected check or run CONFIG KEY_DIRECTORY [--expected-index INDEX]");
        std::optional<u64> expected_index;
        if (argc == 6)
            expected_index = number(J(string(argv[5])));
        validator(s, argv[3], mode == "run", expected_index);
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "Orb validator: " << e.what() << std::endl;
        return 1;
    }
}
