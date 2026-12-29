// SPDX-License-Identifier: GPL-3.0-only
#include "cl/builder.hpp"
#include "fixtures.hpp"
using namespace cl;
using namespace cl::builder;
using namespace cl::fixtures;
namespace {
// Read the decimal JSON representation independently of the SSZ codec.
Bytes<32> amount(const string &str) {
    Bytes<32> out{};
    ensure(!str.empty(), "empty uint256");
    for (char c : str) {
        ensure(c >= '0' && c <= '9', "invalid uint256");
        unsigned carry = c - '0';
        for (auto &b : out) {
            carry += 10 * b;
            b = u8(carry);
            carry >>= 8;
        }
        ensure(!carry, "uint256 overflow");
    }
    return out;
}
struct Check : Gaps {
    const Spec &s;
    const J &fields;
    usize seen = 0;
    template <class T> void operator()(const T &field, const char *name) {
        try {
            auto &value = fields.at(name);
            if constexpr (std::is_same_v<T, Bytes<32>>) {
                if (string(name) == "base_fee_per_gas" || string(name) == "value") {
                    ensure(amount(value.get<string>()) == field, "uint256 mismatch");
                    ++seen;
                    return;
                }
            }
            compare(field, value);
            ++seen;
        } catch (const std::exception &e) {
            throw std::runtime_error(string(name) + " " + e.what());
        }
    }
    template <usize N> void compare(const Bytes<N> &x, const J &j) const {
        ensure(x == fixed<N>(j), "bytes mismatch");
    }
    template <usize N> void compare(const RegistrationData<N> &x, const J &j) const {
        ensure(encode(s, x) == unhex(j.get<string>()), "registration mismatch");
    }
    template <Shape S> void compare(const Bits<S> &x, const J &j) const {
        ensure(encode(s, x) == unhex(j.get<string>()), "bits mismatch");
    }
    template <class T, Shape S, bool Track>
    void compare(const Sequence<T, S, Track> &x, const J &j) const {
        if constexpr (std::is_same_v<T, u8>)
            ensure(std::ranges::equal(x.items(), unhex(j.get<string>())), "byte list mismatch");
        else {
            ensure(j.is_array() && x.size() == j.size(), "list length mismatch");
            for (usize i = 0; i < x.size(); ++i)
                compare(x.at(i), j.at(i));
        }
    }
    template <class T> void compare(const T &x, const J &j) const {
        if constexpr (std::is_integral_v<T>)
            ensure(x == num(j), "uint mismatch");
        else {
            Check child{{}, s, j};
            T::visit(s, x, child);
            ensure(j.is_object() && child.seen == j.size(), "unexpected JSON field");
        }
    }
};
template <class T> T example(const Spec &s, const fs::path &dir, const string &name) {
    try {
        const auto raw = read_file(dir / (name + ".ssz"));
        auto object = decode<T>(s, raw);
        ensure(encode(s, object) == raw, "builder SSZ mismatch");
        auto json = J::parse(text(dir / (name + ".json")));
        auto &v = json.at("value");
        if (v.contains("version"))
            ensure(v.at("version") == names[usize(s.fork)], "wrong example version");
        const J &value = v.contains("version") ? v.at("data") : v;
        Check{{}, s, value}.compare(object, value);
        return object;
    } catch (const std::exception &e) {
        throw std::runtime_error(name + " " + e.what());
    }
}
template <class F> void negative(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("bad builder data accepted");
}
} // namespace
void builder_examples(const fs::path &dir, Fork fork) {
    Spec s(false, fork);
    auto p = dir / names[usize(fork)];
    if (fork == Fork::Gloas) {
        auto prefs = example<Preferences>(s, p, "builder_preferences");
        auto auth = example<SignedBuilderRequestAuth>(s, p, "signed_builder_request_auth");
        auto request = example<PreferencesRequest>(s, p, "builder_preferences_request");
        ensure(encode(s, request.preferences) == encode(s, prefs) &&
                   encode(s, request.auth) == encode(s, auth),
               "Gloas embedded preferences");
        auth.message.data.replace(Buffer(4096, 42));
        auto bytes = encode(s, auth);
        (void)decode<SignedBuilderRequestAuth>(s, bytes);
        bytes.push_back(1);
        negative([&] { (void)decode<SignedBuilderRequestAuth>(s, bytes); });
        return;
    }
    if (fork == Fork::Bellatrix)
        example<Seq<SignedValidatorRegistration, Shape::Registry>>(s, p,
                                                                   "signed_validator_registrations");
    auto bid = example<SignedBuilderBid>(s, p, "signed_builder_bid");
    auto block = example<SignedBlindedBeaconBlock>(s, p, "signed_blinded_beacon_block");
    ensure(bid.message.header == block.message.body.execution_payload_header, "builder header mismatch");
    ensure(bid.message.execution_requests == block.message.body.consensus.execution_requests,
           "builder requests mismatch");
    ExecutionPayload payload;
    if (s.has(Fork::Deneb)) {
        auto bundle = example<PayloadAndBlobs>(s, p, "execution_payload_and_blobs_bundle");
        bundle.blobs_bundle.check_layout(s);
        bundle.blobs_bundle.proofs.pop();
        negative([&] { bundle.blobs_bundle.check_layout(s); });
        payload = std::move(bundle.execution_payload);
    } else
        payload = example<ExecutionPayload>(s, p, "execution_payload");
    // OpenAPI uses placeholder roots. Build a consistent header for the
    // round trip, then mutate one transaction to require a rejection.
    block.message.body.execution_payload_header = execution_header(s, payload);
    auto full = unblind(s, block, payload);
    ensure(hash_tree_root(s, block) == hash_tree_root(s, full), "signed blinded root mismatch");
    payload.transactions.edit(0).edit(0) ^= 1;
    negative([&] { (void)unblind(s, block, payload); });
}
void ethlambda_builder(const fs::path &dir) {
    auto other = dir / "ethlambda/crates/common/types/tests/fixtures/builder_specs";
    auto spec = dir / "builder-specs/examples";
    for (string item : {"bellatrix/signed_validator_registrations", "fulu/signed_builder_bid",
                        "fulu/signed_blinded_beacon_block", "fulu/execution_payload_and_blobs_bundle"})
        for (auto ext : {".ssz", ".json"})
            ensure(read_file(other / (item + ext)) == read_file(spec / (item + ext)),
                   "Ethlambda builder fixture drift");
}
