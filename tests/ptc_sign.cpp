// SPDX-License-Identifier: GPL-3.0-only
// Offline only. Continue the disposable height-11 fixture from attestation.cpp
// at leaf 3. Only a synthetic journal directory is accepted, no key input.
#include "cl/attester.hpp"
#include "cl/ptc_sign.hpp"
#include <iostream>

using namespace cl;
namespace {
template <class F> void reject(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("unexpectedly accepted an invalid PTC vote");
}

void run(const fs::path &dir) {
    Spec s(false, Fork::Izar);
    s.epochs.fill(0);
    s.versions[usize(Fork::Izar)] = {0xab, 0x01, 0x23, 0x45};
    ValidatorKey key;
    key.key_seed[0] = 11;
    key.key_seed[15] = 123;
    auto pub = unhex("e9ce0b754b44ade66dac62d07cdb877a4d1bb2141beefa186f3213a79701e119ac017ec2d4e67982");
    std::copy(pub.begin(), pub.end(), key.public_key.begin());
    key.vrf_root[0] = 1;
    const auto cache = unhex("00000000ff0700001cc6d63cae945c87eb4477c193ec1fd6b0c29ae179e2538efbad6b4181"
                             "5474fc0b1283242d24a430");
    auto state = zero<BeaconState>(s);
    state.genesis_validators_root.fill(0x11);
    const auto genesis = state.genesis_validators_root;
    state.fork.current_version = s.version(Fork::Izar);
    Validator validator{.exit_epoch = FAR_FUTURE};
    validator.izar.data = std::make_shared<IzarValidator>(
        IzarValidator{.pq_pubkey = key.public_key, .vrf_root = key.vrf_root});
    state.validators.push_back({});
    state.validators.push_back(validator);
    Shared shared;
    Step step(s, state, shared);

    // Repeated seats must result in a single reservation.
    const usize place = s.slots_per_epoch + 5;
    Ptc committee(std::vector<u64>(s.ptc_seats(), 1));
    state.ptc_window.set(place, committee);
    PtcObservation obs{};
    PayloadAttestationMessage vote{};
    auto prepare = [&](u64 slot, u64 elapsed, std::optional<u64> seen, bool blobs) {
        state.latest_block_header.slot = state.slot = slot;
        auto header = state.latest_block_header;
        header.state_root = step.state_root();
        obs = {slot, 1, hash_tree_root(s, header), elapsed, seen, blobs};
        vote = {.validator_index = 1, .data = {obs.head, slot, seen && *seen < 6000, blobs}};
    };
    auto check = [&](LeafJournal &journal) {
        auto signed_vote = sign_izar_ptc(step, obs, vote, key, journal, cache);
        auto wire = encode(s, signed_vote);
        auto received = decode<PayloadAttestationMessage>(s, wire);
        ensure(received == signed_vote, "bad PTC wire");
        verify_izar_ptc(step, obs, received);
        auto root = checked_ptc_root(step, obs, received);
        auto other = step.message(received.data, DOMAIN_BEACON_ATTESTER, step.current_epoch());
        ensure(!PqCheck{key.public_key, other, received.pq_signature}.valid(), "wrong domain accepted");
        received.pq_signature.back() ^= 1;
        reject([&] { verify_izar_ptc(step, obs, received); });
        reject([&] { (void)decode<PayloadAttestationMessage>(s, View(wire).first(wire.size() - 1)); });
        reject([&] { (void)decode<PayloadAttestationMessage>(s.at(Fork::Heze), wire); });
        reject([&] { sign_izar_ptc(step, obs, vote, key, journal, cache); });
        std::cout << hex(wire) << " " << hex(root) << "\n";
    };
    SingleAttestation attestation{.attester_index = 1,
                                  .data = {.slot = 197, .source = {5, {}}, .target = {6, {}}}};
    {
        LeafJournal journal(dir, genesis, key.public_key);
        auto sign = [&] { return sign_izar_ptc(step, obs, vote, key, journal, cache); };
        auto bad = [&](auto &field, auto value) {
            auto old = std::exchange(field, value);
            reject(sign);
            field = old;
        };
        prepare(197, 5000, 4999, true);
        bad(vote.validator_index, 0);
        bad(obs.validator_index, 0);
        bad(vote.data.slot, 198);
        bad(obs.slot, 198);
        bad(state.slot, 198);
        bad(state.latest_block_header.slot, 196);
        bad(state.latest_block_header.body_root[0], 1);
        bad(vote.data.beacon_block_root[0], vote.data.beacon_block_root[0] ^ 1);
        bad(state.fork.current_version[0], 0);
        bad(state.fork.epoch, 7);
        bad(step.s.fork, Fork::Heze);
        bad(state.genesis_validators_root[0], 0);
        bad(key.public_key[0], 0);
        bad(key.vrf_root[0], 0);
        bad(state.validators.edit(1).slashed, true);
        bad(state.validators.edit(1).exit_epoch, 6);
        state.ptc_window.set(place, Ptc(std::vector<u64>(s.ptc_seats(), 0)));
        reject(sign);
        state.ptc_window.set(place, {});
        reject(sign);
        state.ptc_window.set(place, committee);
        bad(vote.signature[0], 1);
        bad(vote.pq_signature[0], 1);
        bad(vote.data.payload_present, false);
        bad(vote.data.blob_data_available, false);
        bad(obs.elapsed_ms, 4998);
        bad(obs.elapsed_ms, 9001);
        prepare(197, 8999, 5999, false);
        reject(sign);
        prepare(197, 8999, {}, true);
        reject(sign);
        prepare(197, 5000, 4999, true);
        check(journal); // leaf 3
        attestation.data.beacon_block_root = obs.head;
        auto signed_att = sign_izar_attestation(s, genesis, attestation, key, journal, cache);
        ensure(signed_att.pq_signature[3] == 4, "attester did not share PTC leaf budget");
        prepare(229, 9000, 5999, false);
        reject([&] { sign_izar_ptc(step, obs, vote, key, journal, {}); }); // burn leaf 5
    }
    {
        LeafJournal journal(dir, genesis, key.public_key);
        reject([&] { sign_izar_ptc(step, obs, vote, key, journal, cache); });
        prepare(261, 9000, 5999, false);
        check(journal); // leaf 6
        prepare(293, 9000, 6000, true);
        check(journal); // leaf 7, exactly at the payload deadline is late
        prepare(325, 9000, {}, false);
        check(journal); // leaf 8
        reject([&] { sign_izar_attestation(s, genesis, attestation, key, journal, cache); });
    }
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 2, "expected a synthetic journal directory");
        set_threads(4);
        run(argv[1]);
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
