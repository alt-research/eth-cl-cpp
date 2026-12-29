// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_binary.hpp"
#include "cl/io.hpp"
#include "cl/light.hpp"
#include <iostream>

using namespace cl;
namespace {
void rejects(auto action, const char *why) {
    try {
        action();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid(why);
}

// Independent Beacon API framing. Only the payload itself uses the SSZ writer.
Buffer frame(const Bytes<4> &digest, View payload) {
    const u64 length = 4 + payload.size();
    Buffer out;
    for (unsigned shift = 0; shift < 64; shift += 8)
        out.push_back(u8(length >> shift));
    append(out, digest);
    append(out, payload);
    return out;
}

void transitions(const Spec &network, const Root &genesis) {
    Buffer range;
    std::vector<std::pair<Fork, LightClientUpdate>> expected;
    for (auto fork : FORKS) {
        if (fork < Fork::Altair || fork > Fork::Heze)
            continue;
        const auto s = network.at(fork);
        const auto epoch = s.start_of(fork);
        // Attestation at the last slot before a fork. The signature is in
        // the next epoch and finality can refer to an older fork.
        auto boot = zero<LightClientBootstrap>(s);
        boot.header.beacon.slot = (epoch + 1) * s.slots_per_epoch - 1;
        boot.header.beacon.state_root[3] = u8(epoch);
        if (fork >= Fork::Gloas)
            boot.header.execution_block_hash[5] = 1;
        else if (fork >= Fork::Capella)
            boot.header.execution.extra_data = Buffer{1, 2, 3};
        boot.current_sync_committee.pubkeys.edit(0)[2] = 4;
        boot.current_sync_committee_branch.edit(0)[7] = 11;
        auto bootstrap = encode(s, boot);
        ensure(read_light_bootstrap_ssz(network, fork, bootstrap) == boot, "bootstrap mismatch");

        auto update = zero<LightClientUpdate>(s);
        update.attested_header = boot.header;
        update.sync_aggregate.sync_committee_bits.set(3, true);
        update.sync_aggregate.sync_committee_signature[8] = 29;
        update.signature_slot = boot.header.beacon.slot + 1;
        LightClientOptimisticUpdate short_update{update.attested_header, update.sync_aggregate,
                                                 update.signature_slot};
        auto optimistic = encode(s, short_update);
        ensure(read_light_optimistic_ssz(network, fork, optimistic) == update,
               "incorrect optimistic update defaults");
        update.finalized_header.beacon.slot = epoch * s.slots_per_epoch - 1;
        update.finalized_header.beacon.body_root[1] = 2;
        update.finality_branch.edit(0)[0] = 3;
        auto finality =
            encode(s, LightClientFinalityUpdate{update.attested_header, update.finalized_header,
                                                update.finality_branch, update.sync_aggregate,
                                                update.signature_slot});
        ensure(read_light_finality_ssz(network, fork, finality) == update,
               "incorrect finality update defaults");
        if (fork == Fork::Altair) {
            // Bellatrix has the exact same wire shape.
            rejects([&] { read_light_bootstrap_ssz(network, Fork::Bellatrix, bootstrap); },
                    "accepted wrong bootstrap version");
            rejects([&] { read_light_finality_ssz(network, Fork::Bellatrix, finality); },
                    "accepted finality signature-slot version");
            rejects([&] { read_light_optimistic_ssz(network, Fork::Bellatrix, optimistic); },
                    "accepted optimistic signature-slot version");
            rejects([&] { read_light_finality_ssz(network, fork, optimistic); },
                    "accepted optimistic body as finality");
            rejects([&] { read_light_optimistic_ssz(network, fork, finality); },
                    "accepted finality body as optimistic");
        }
        if (fork == Fork::Capella) {
            ++bootstrap[0];
            rejects([&] { read_light_bootstrap_ssz(network, fork, bootstrap); },
                    "accepted noncanonical header offset");
        }
        update.next_sync_committee.aggregate_pubkey[6] = 8;
        update.next_sync_committee_branch.edit(0)[0] = 33;
        append(range, frame(fork_digest(s, epoch, genesis), encode(s, update)));
        expected.emplace_back(fork, std::move(update));
    }
    ensure(expected.size() == 8 && read_light_range_ssz(network, genesis, range) == expected,
           "mixed-fork range mismatch");
}

void framing(const Spec &network, const Root &genesis) {
    const auto s = network.at(Fork::Altair);
    auto update = zero<LightClientUpdate>(s);
    update.attested_header.beacon.slot = 15;
    update.signature_slot = 16;
    const auto payload = encode(s, update);
    const auto digest = fork_digest(network, 1, genesis);
    const auto one = frame(digest, payload);
    auto invalid = [&](View body, const char *why) {
        rejects([&] { read_light_range_ssz(network, genesis, body); }, why);
    };
    invalid({}, "accepted empty range");
    invalid(View(one).first(7), "accepted incomplete length");
    invalid(Buffer(8), "accepted zero length");
    invalid(frame(digest, {}), "accepted digest without payload");
    invalid(View(one).first(one.size() - 1), "accepted truncated chunk");
    invalid(frame(digest, View(payload).subspan(1)), "accepted short SSZ payload");
    auto bad = one;
    std::reverse(bad.begin(), bad.begin() + 8);
    invalid(bad, "accepted big-endian length");
    bad = one;
    bad[4] = 1;
    invalid(bad, "truncated length to 32 bits");
    std::fill_n(bad.begin(), 8, 0xff);
    invalid(bad, "accepted overflowing length");
    bad = one;
    bad.push_back(0);
    invalid(bad, "accepted trailing byte");
    bad = one;
    append(bad, one);
    bad.pop_back();
    invalid(bad, "ignored incomplete final chunk");
    bad = one;
    bad[8] ^= 1;
    invalid(bad, "accepted corrupted digest");
    invalid(frame(fork_digest(network, 2, genesis), payload), "accepted signature-slot context");
    rejects([&] { read_light_range_ssz(network, {}, one); }, "accepted unrelated genesis");
    for (auto fork : {Fork::Phase0, Fork::Izar}) {
        const auto at = network.start_of(fork);
        const auto wire = network.at(fork);
        auto unsupported = zero<LightClientUpdate>(wire);
        unsupported.attested_header.beacon.slot = at * network.slots_per_epoch;
        invalid(frame(fork_digest(network, at, genesis), encode(wire, unsupported)),
                "accepted unsupported range fork");
        auto boot = zero<LightClientBootstrap>(wire);
        boot.header = unsupported.attested_header;
        const auto encoded = encode(wire, boot);
        rejects([&] { read_light_bootstrap_ssz(network, fork, encoded); },
                "accepted unsupported bootstrap fork");
    }
    // Period ordering is a separate caller check. Repeat the same valid
    // wire object to isolate the response count boundary.
    Buffer many;
    for (unsigned i = 0; i < 128; ++i)
        append(many, one);
    ensure(read_light_range_ssz(network, genesis, many).size() == 128, "rejected 128 updates");
    append(many, one);
    invalid(many, "accepted 129 updates");
}

void mainnet_rotation() {
    // Mainnet Fulu BPO2 context, independently pinned in tests/wire.cpp.
    const auto genesis =
        chunk(unhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"));
    const Bytes<4> bpo2{0x8c, 0x9f, 0x62, 0xfe};
    const Spec s(false, Fork::Fulu);
    auto u = zero<LightClientUpdate>(s);
    u.attested_header.beacon.slot = 419072 * s.slots_per_epoch;
    u.signature_slot = u.attested_header.beacon.slot + 1;
    auto reply = read_light_range_ssz(s, genesis, frame(bpo2, encode(s, u)));
    ensure(reply.size() == 1 && reply[0].first == Fork::Fulu && reply[0].second == u,
           "wrong mainnet BPO2 range");
    --u.attested_header.beacon.slot;
    --u.signature_slot;
    const auto before = encode(s, u);
    rejects([&] { read_light_range_ssz(s, genesis, frame(bpo2, before)); },
            "accepted next BPO digest within the same fork");
    reply = read_light_range_ssz(s, genesis, frame(fork_digest(s, 419071, genesis), before));
    ensure(reply.size() == 1 && reply[0].second == u, "wrong pre-BPO2 context");
}
} // namespace

int main() {
    try {
        Spec network(true);
        for (auto fork : FORKS)
            network.epochs[usize(fork)] = usize(fork);
        const auto genesis = number_chunk(42);
        transitions(network, genesis);
        framing(network, genesis);
        mainnet_rotation();
        std::cout << "Light client SSZ transitions, defaults, framing and BPO rotation passed\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
