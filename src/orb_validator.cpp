// SPDX-License-Identifier: GPL-3.0-only
// Single-validator attester for the public orb-devnet-1 Izar test network.
// The public Beacon API is the trusted source for the head and its state.
#include "cl/beacon_http.hpp"
#include "cl/node.hpp"
#include "cl/keystore.hpp"
#include "cl/journal.hpp"
#include "cl/orb_deposit.hpp"
#include "cl/attester.hpp"
#include <json.hpp>
#include <chrono>
#include <charconv>
#include <iostream>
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
struct Beacon {
    fs::path fixture;
    Buffer get(const string &file, const string &path, bool binary = false,
               const string &body = {}) const {
        if (!fixture.empty()) {
            ensure(!file.empty(), "fixture may not issue requests");
            return read_file(fixture / file);
        }
        return beacon_query(endpoint + path, binary, body);
    }
    J json(const string &file, const string &path, const string &body = {}) const {
        return J::parse(get(file, path, false, body));
    }
    void network(const Spec &s) const {
        ensure(s.deposit_chain_id == chain_id &&
                   s.version(Fork::Izar) == Bytes<4>{0xa0, 0x88, 0x22, 0x95} &&
                   s.start_of(Fork::Izar) == 0 && s.slots_per_epoch == 32 &&
                   s.slot_duration_ms == 12000 &&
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
    BeaconState head(Spec &s) const {
        auto sync = json("sync.json", "v1/node/syncing").at("data");
        ensure(sync.at("is_syncing") == false && sync.at("is_optimistic") == false &&
                   sync.at("el_offline") == false && number(sync.at("sync_distance")) <= 2,
               "node not ready");
        auto res = json("head.json", "v1/beacon/headers/head");
        auto &h = res.at("data");
        ensure(res.at("execution_optimistic") == false && h.at("canonical") == true, "unsafe head");
        auto &m = h.at("header").at("message");
        auto slot = number(m.at("slot")), latest = number(sync.at("head_slot"));
        ensure(slot <= saturating_add(latest, 2) && latest <= saturating_add(slot, 2),
               "head disagreement");
        if (fixture.empty()) {
            auto current = clock_slot();
            ensure(slot <= current && current - slot <= 2, "stale or future head");
        }
        auto state = load_state(s, get("state.ssz", "v2/debug/beacon/states/" + to_string(slot), true));
        ensure(s.fork == Fork::Izar && state.slot == slot && state.genesis_time == launch &&
                   state.genesis_validators_root == genesis,
               "wrong Orb state");
        BeaconBlockHeader header{slot, number(m.at("proposer_index")), root(m.at("parent_root")),
                                 root(m.at("state_root")), root(m.at("body_root"))};
        auto state_root = hash_tree_root(s, state);
        ensure(state_root == header.state_root && hash_tree_root(s, header) == root(h.at("root")) &&
                   latest_root(s, state, state_root) == root(h.at("root")),
               "inconsistent head state");
        return state;
    }
};
struct Duty {
    u64 slot, index, committee, count, position, length;
    bool operator==(const Duty &) const = default;
};
using Duties = std::map<u64, Duty>;
Duties compare_duties(const Beacon &node, Step &step, const std::vector<u64> &ids) {
    auto e = step.current_epoch();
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
void compare_epoch(const Beacon &node, Step &step) {
    const auto epoch = step.current_epoch(), start = step.start_of(epoch);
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
    const auto proposers =
        node.json("proposers.json", "v1/validator/duties/proposer/" + to_string(epoch));
    auto &duties = proposers.at("data");
    ensure(start && proposers.at("execution_optimistic") == false && duties.is_array() &&
               duties.size() == count &&
               root(proposers.at("dependent_root")) == step.block_root_at(start - 1),
           "unexpected proposer duties");
    visited.assign(count, false);
    for (auto &d : duties) {
        auto slot = number(d.at("slot")), index = number(d.at("validator_index"));
        ensure(slot >= start && slot < start + count && !visited.at(slot - start),
               "wrong proposer slot");
        visited[slot - start] = true;
        ensure(step.proposer_at(slot) == index &&
                   d.at("pubkey") == hex(step.state.validators.at(index).pq().pq_pubkey),
               "wrong proposer");
    }
    std::cout << "committees " << rows.size() << " members " << checked << " proposers " << duties.size()
              << std::endl;
}
void audit(const Beacon &node, Spec s) {
    node.network(s);
    auto state = node.head(s);
    Shared cache;
    Step step(s, state, cache);
    std::vector<u64> ids;
    for (u64 i = 0; i < 128; ++i)
        ids.push_back(i);
    (void)compare_duties(node, step, ids);
    compare_epoch(node, step);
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
void validate_vote(Step &step, const Duty &duty, const AttestationData &data) {
    auto &state = step.state;
    auto epoch = step.epoch_of(duty.slot);
    ensure(data.slot == duty.slot && state.slot == data.slot && data.target.epoch == epoch &&
               data.index == 0,
           "not a same-slot attestation");
    ensure(data.source == state.current_justified_checkpoint && data.source.epoch <= epoch,
           "wrong justified source");
    auto head = latest_root(step.s, state, step.state_root());
    ensure(data.beacon_block_root == head, "attestation does not match current head");
    auto start = step.start_of(epoch);
    auto target = start == data.slot ? head : step.block_root_at(start);
    ensure(target == data.target.root, "wrong target root");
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
void publish(const Beacon &node, Spec s, const Duty &duty, const ValidatorKey &key,
             const Address &withdrawal, LeafJournal &journal, View cache) {
    ensure(node.fixture.empty(), "cannot publish from fixtures");
    auto start = launch * 1000 + duty.slot * 12000;
    auto due = start + s.slot_duration_ms * s.attestation_due_bps_gloas / 10000;
    if (auto now = now_ms(); now < due)
        std::this_thread::sleep_for(std::chrono::milliseconds(due - now));
    ensure(clock_slot() == duty.slot, "attestation slot elapsed");
    auto state = node.head(s);
    verify_key(state, duty.index, key, withdrawal);
    ensure(is_active(state.validators.at(duty.index), duty.slot / 32) && state.slot == duty.slot,
           "no active same-slot duty");
    Shared shared;
    Step step(s, state, shared);
    auto response =
        node.json("", "v1/validator/attestation_data?committee_index=" + to_string(duty.committee) +
                          "&slot=" + to_string(duty.slot));
    auto &row = response.at("data");
    AttestationData data{number(row.at("slot")), number(row.at("index")),
                         root(row.at("beacon_block_root")), checkpoint(row.at("source")),
                         checkpoint(row.at("target"))};
    validate_vote(step, duty, data);
    auto block = decode<SignedBeaconBlock>(
        s, node.get("", "v2/beacon/blocks/" + hex(data.beacon_block_root), true));
    ensure(hash_tree_root(s, block.message) == data.beacon_block_root, "wrong attestation block");
    step.expect_block_signature(block);
    step.settle();
    ensure(now_ms() < start + 11000 && clock_slot() == duty.slot, "insufficient signing time");
    SingleAttestation unsigned_vote{
        .committee_index = duty.committee, .attester_index = duty.index, .data = data};
    auto vote = sign_izar_attestation(s, genesis, unsigned_vote, key, journal, cache);
    auto wire = encode(s, vote); // SSZ list of one fixed-size SingleAttestation
    ensure(clock_slot() == duty.slot, "expired before submission");
    submit_izar_attestation(endpoint + "v2/beacon/pool/attestations", wire);
    std::cout << "submitted attestation slot " << duty.slot << " index " << duty.index << std::endl;
}
void validator(Spec s, const fs::path &home, bool run) {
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
    node.network(s);
    do {
        auto state = node.head(s);
        auto epoch = state.slot / 32;
        ensure(state.slot < 1048576, "devnet key lifetime reached");
        auto count = state.validators.size();
        u64 index = count;
        for (usize i = 0; i < count; ++i) {
            if (state.validators[i].pq().pq_pubkey != key.public_key)
                continue;
            ensure(index == count, "duplicated validator key");
            index = i;
        }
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
                auto duties = compare_duties(node, step, {index});
                if (duties.contains(index)) {
                    auto d = duties.at(index);
                    std::cout << "attestation assigned " << d.slot << std::endl;
                    if (run && clock_slot() <= d.slot)
                        publish(node, s, d, key, withdrawal, journal, cache);
                }
            } else {
                ensure(epoch < v.exit_epoch, "validator exited");
                std::cout << "index " << index << " activation epoch " << v.activation_epoch
                          << std::endl;
            }
        }
        if (!run)
            return;
        const u64 wake = launch * 1000 + (epoch + 1) * 32 * 12000 + 1200;
        std::this_thread::sleep_for(
            std::chrono::milliseconds(std::max<u64>(1000, saturating_sub(wake, now_ms()))));
    } while (run);
}
} // namespace
int main(int argc, char **argv) {
    try {
        ensure(argc >= 3, "expected audit CONFIG [--fixture DIR]");
        auto s = read_network(text(argv[2]));
        set_threads(4);
        if (string(argv[1]) == "audit") {
            ensure(argc == 3 || (argc == 5 && string(argv[3]) == "--fixture"),
                   "invalid audit arguments");
            audit(Beacon{argc == 5 ? argv[4] : ""}, s);
            return 0;
        }
        ensure(argc == 4 && (string(argv[1]) == "check" || string(argv[1]) == "run"),
               "expected check or run CONFIG KEY_DIRECTORY");
        validator(s, argv[3], string(argv[1]) == "run");
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "Orb validator: " << e.what() << std::endl;
        return 1;
    }
}
