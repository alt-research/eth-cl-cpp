// SPDX-License-Identifier: GPL-3.0-only
// Offline Orb devnet 1. No key loading, signing, submission or network.
#include "cl/node.hpp"
#include "cl/ptc_sign.hpp"
#include <charconv>
#include <iostream>

using namespace cl;
namespace {
constexpr auto usage =
    R"(ptc-prepare CONFIG PARENT_STATE PARENT_STATE_ROOT SIGNED_BLOCK SLOT HEAD VALIDATOR
            SIGNED_ENVELOPE ENVELOPE_MS OBSERVED_MS available|unavailable [--check MESSAGE]
  Times are milliseconds from slot start. Supply local blob availability explicitly.
  --check validates a signed SSZ PayloadAttestationMessage against this observation.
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

void run(int argc, char **argv) {
    ensure(argc == 12 || (argc == 14 && std::string_view(argv[12]) == "--check"), usage);
    const auto anchor = read_root(argv[3]);
    const std::string_view availability(argv[11]);
    ensure(availability == "available" || availability == "unavailable", "expected blob availability");
    const PtcObservation obs{decimal(argv[5]),  decimal(argv[7]), read_root(argv[6]),
                             decimal(argv[10]), decimal(argv[9]), availability == "available"};
    auto s = read_network(text(argv[1]));
    ensure(s.deposit_chain_id == 708091751 && s.start_of(Fork::Izar) == 0 &&
               s.version(Fork::Izar) == Bytes<4>{0xa0, 0x88, 0x22, 0x95} && s.slots_per_epoch == 32 &&
               s.slot_duration_ms == 12000 && s.payload_due_bps == 5000 &&
               s.payload_attestation_due_bps == 7500 && s.ptc_size_izar == 32,
           "expected Orb devnet 1 Izar configuration");
    auto state = load_state(s, read_file(argv[2]));
    const auto genesis =
        chunk(unhex("18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3"));
    ensure(state.genesis_time == 1798466460 && state.genesis_validators_root == genesis,
           "expected Orb devnet 1 genesis");

    Options opts;
    opts.quiet = true;
    Chain chain(s, state, opts);
    ensure(chain.root == anchor, "trusted parent state root mismatch");
    chain.apply(read_file(argv[4]), obs.slot);
    ensure(chain.head == obs.head, "unexpected PTC head");
    // Check the signed envelope and recompute its execution block hash even
    // for a late envelope. An error must never turn into a negative vote.
    chain.fetch = [&](u64 slot, const Root &head) {
        ensure(slot == obs.slot && head == obs.head, "unexpected envelope request");
        return read_file(argv[8]);
    };
    chain.finish();
    ensure(chain.verified_envelopes == 1, "unverified envelope");
    const auto vote = assemble_izar_ptc(chain.step.s, obs);
    const auto root = checked_ptc_root(chain.step, obs, vote);
    if (argc == 14) {
        auto signed_vote = decode<PayloadAttestationMessage>(chain.step.s, read_file(argv[13]));
        verify_izar_ptc(chain.step, obs, signed_vote);
    }
    const auto &committee = chain.step.ptc(obs.slot);
    std::cout << "validator " << obs.validator_index << " slot " << obs.slot << " seats "
              << std::ranges::count(committee, obs.validator_index) << " head " << hex(obs.head)
              << " payload_present " << vote.data.payload_present << " blob_data_available "
              << vote.data.blob_data_available << " checked_signature " << (argc == 14) << "\n"
              << "pubkey " << hex(chain.step.validator(obs.validator_index).pq().pq_pubkey)
              << " signing_root " << hex(root) << "\n"
              << "unsigned_ssz " << hex(encode(chain.step.s, vote)) << "\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << usage;
            return 0;
        }
        run(argc, argv);
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "ptc-prepare: " << e.what() << "\n";
        return 1;
    }
}
