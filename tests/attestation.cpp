// SPDX-License-Identifier: GPL-3.0-only
// Offline signing test with tests/xmss_sign.cpp's synthetic height-11 key.
// Leaf 2047 belongs to the published fixture. These checks use leaves 0 to 3.
#include "cl/attester.hpp"
#include "cl/beacon_http.hpp"
#include <charconv>
#include <iostream>

using namespace cl;
namespace {
template <class F> void reject(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("unexpectedly accepted an invalid attestation");
}
template <usize N> Bytes<N> fixed(std::string_view x) {
    auto raw = unhex(x);
    ensure(raw.size() == N, "wrong fixture length");
    Bytes<N> result;
    std::copy_n(raw.begin(), N, result.begin());
    return result;
}
Root repeated(u8 byte) {
    Root result;
    result.fill(byte);
    return result;
}
void verify(const Spec &s, const PqPubkey &pk, const Root &genesis, const SingleAttestation &vote,
            Root expected, const Root &domain) {
    ensure(compute_domain(s, DOMAIN_BEACON_ATTESTER, s.version(Fork::Izar), genesis) == domain,
           "wrong attester domain");
    ensure(signing_root(s, vote.data, domain) == expected, "wrong signing root");
    auto wire = encode(s, vote);
    using Batch = Seq<SingleAttestation, Shape::One>;
    auto received = decode<Batch>(s, wire);
    ensure(received.size() == 1 && received.at(0) == vote && encode(s, received) == wire,
           "SSZ attestation batch");
    auto sig = received.at(0).pq_signature;
    ensure(PqCheck{pk, expected, sig}.valid(), "wire signature invalid");
    auto data = vote.data;
    data.beacon_block_root[0] ^= 1;
    ensure(!PqCheck{pk, signing_root(s, data, domain), sig}.valid(), "changed vote accepted");
    auto other = domain;
    other[0] = DOMAIN_BEACON_PROPOSER[0];
    ensure(!PqCheck{pk, signing_root(s, vote.data, other), sig}.valid(), "proposer domain accepted");
    sig.back() ^= 1;
    ensure(!PqCheck{pk, expected, sig}.valid(), "altered XMSS signature accepted");
    reject([&] { (void)decode<Batch>(s, View(wire).first(wire.size() - 1)); });
    reject([&] { (void)decode<Batch>(s.at(Fork::Heze), wire); });
    std::cout << hex(wire) << '\n';
}
void run(const fs::path &dir, const Root &domain, const Root &first, const Root &last,
         const Root &full) {
    Spec s(false, Fork::Izar);
    s.epochs.fill(0);
    s.versions[usize(Fork::Izar)] = {0xab, 0x01, 0x23, 0x45};
    const Root genesis = repeated(0x11);
    ValidatorKey key;
    key.key_seed[0] = 11;
    key.key_seed[15] = 123;
    key.public_key =
        fixed<40>("e9ce0b754b44ade66dac62d07cdb877a4d1bb2141beefa186f3213a79701e119ac017ec2d4e67982");
    const auto cache = unhex("00000000ff0700001cc6d63cae945c87eb4477c193ec1fd6b0c29ae179e2538efbad6b4181"
                             "5474fc0b1283242d24a430");
    SingleAttestation vote{.committee_index = 1,
                           .attester_index = 14,
                           .data = {.slot = 101,
                                    .index = 0,
                                    .beacon_block_root = repeated(0x22),
                                    .source = {2, repeated(0x33)},
                                    .target = {3, repeated(0x44)}}};
    {
        LeafJournal journal(dir, genesis, key.public_key);
        auto sign = [&](const SingleAttestation &v, std::optional<FullAttestationHead> head = {}) {
            return sign_izar_attestation(s, genesis, v, key, journal, cache, head);
        };
        ensure(journal.matches(genesis, key.public_key), "journal identity");
        reject([&] { sign_izar_attestation(s, repeated(0x12), vote, key, journal, cache); });
        ValidatorKey wrong;
        reject([&] { sign_izar_attestation(s, genesis, vote, wrong, journal, cache); });
        reject([&] { sign_izar_attestation(s.at(Fork::Heze), genesis, vote, key, journal, cache); });
        auto bad = vote;
        bad.data.index = 1;
        reject([&] { sign(bad); });
        const auto head = vote.data.beacon_block_root;
        reject([&] { sign(vote, FullAttestationHead{100, head}); }); // Index zero with Full.
        reject([&] { sign(bad, FullAttestationHead{100, repeated(0x23)}); });
        for (u64 slot : {98, 101, 102})
            reject([&] { sign(bad, FullAttestationHead{slot, head}); });
        bad.data.index = 2;
        reject([&] { sign(bad, FullAttestationHead{100, head}); });
        bad.data.index = 1;
        bad.data.beacon_block_root = {};
        reject([&] { sign(bad, FullAttestationHead{100, {}}); });
        bad = vote;
        bad.data.source.epoch = 3;
        reject([&] { sign(bad); });
        bad = vote;
        bad.data.slot = 128;
        reject([&] { sign(bad); });
        bad = vote;
        bad.pq_signature[4] = 1;
        reject([&] { sign(bad); });
        // All precondition failures above must leave target 3 and leaf 0 available.
        verify(s, key.public_key, genesis, sign(vote), first, domain);
        reject([&] { sign(vote); });
    }
    {
        LeafJournal journal(dir, genesis, key.public_key);
        auto sign = [&] { return sign_izar_attestation(s, genesis, vote, key, journal, cache); };
        vote.data.beacon_block_root[0] ^= 1;
        reject(sign); // Conflicting target after restart.
        vote.data.beacon_block_root[0] ^= 1;
        vote.data.slot = 133;
        vote.data.target.epoch = 4;
        vote.data.source.epoch = 1;
        reject(sign); // Surround vote.
        vote.data.source.epoch = 3;
        reject([&] { sign_izar_attestation(s, genesis, vote, key, journal, {}); });
    }
    {
        LeafJournal journal(dir, genesis, key.public_key);
        auto sign = [&] { return sign_izar_attestation(s, genesis, vote, key, journal, cache); };
        reject(sign); // Signing failure still consumed target 4 and leaf 1.
        vote.data.slot = 165;
        vote.data.source.epoch = 4;
        vote.data.target.epoch = 5;
        verify(s, key.public_key, genesis, sign(), last, domain);
        vote.data.slot = 197;
        vote.data.index = 1;
        vote.data.source.epoch = 5;
        vote.data.target.epoch = 6;
        auto sign_full = [&] {
            return sign_izar_attestation(s, genesis, vote, key, journal, cache,
                                         FullAttestationHead{195, vote.data.beacon_block_root});
        };
        verify(s, key.public_key, genesis, sign_full(), full, domain);
        reject(sign_full);
        vote.data.index = 0;
        reject(sign); // Same target cannot be signed again under the default policy.
    }
}
} // namespace
int main(int argc, char **argv) {
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--post-fixture") {
            std::string_view raw = argv[2];
            unsigned port = 0;
            auto [end, error] = std::from_chars(raw.data(), raw.data() + raw.size(), port);
            ensure(error == std::errc{} && end == raw.data() + raw.size() && port > 1023 &&
                       port <= 65535,
                   "invalid test port");
            std::string wire;
            std::getline(std::cin, wire);
            auto bytes = unhex(wire);
            ensure(bytes.size() == 2408, "invalid fixture size");
            submit_izar_attestation("http://127.0.0.1:" + std::to_string(port) +
                                        "/eth/v2/beacon/pool/attestations",
                                    bytes, 1000);
            return 0;
        }
        ensure(argc == 6, "fixture directory, domain and three expected signing roots required");
        set_threads(4);
        run(argv[1], fixed<32>(argv[2]), fixed<32>(argv[3]), fixed<32>(argv[4]), fixed<32>(argv[5]));
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
