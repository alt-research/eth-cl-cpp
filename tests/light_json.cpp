// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_json.hpp"
#include "fixtures.hpp"

using namespace cl;
using cl::fixtures::J;
namespace {
constexpr std::string_view bootstrap = "LightClientBootstrap", full = "LightClientUpdate";
constexpr std::string_view finality = "LightClientFinalityUpdate",
                           optimistic = "LightClientOptimisticUpdate";

J wrapper(Fork fork, const fs::path &dir) {
    return {{"version", std::string(names[usize(fork)])}, {"data", fixtures::yaml(dir / "value.yaml")}};
}

Buffer narrow(const Spec &s, const LightClientUpdate &u, std::string_view type) {
    if (type == full)
        return encode(s, u);
    // Short responses expand to a full update. Even absent fixed-size SSZ
    // vectors must have the right dimensions for this preset and fork.
    auto empty = zero<LightClientUpdate>(s);
    ensure(u.next_sync_committee == empty.next_sync_committee &&
               u.next_sync_committee_branch == empty.next_sync_committee_branch,
           "missing committee fields are not SSZ defaults");
    if (type == finality)
        return encode(s,
                      LightClientFinalityUpdate{u.attested_header, u.finalized_header, u.finality_branch,
                                                u.sync_aggregate, u.signature_slot});
    ensure(type == optimistic && u.finalized_header == empty.finalized_header &&
               u.finality_branch == empty.finality_branch,
           "missing finality fields are not SSZ defaults");
    return encode(s, LightClientOptimisticUpdate{u.attested_header, u.sync_aggregate, u.signature_slot});
}

void check(const Spec &s, std::string_view type, const fs::path &dir) {
    const auto input = wrapper(s.fork, dir);
    const auto expected = read_file(dir / "serialized.ssz_snappy");
    if (type == bootstrap) {
        auto [fork, value] = read_light_bootstrap_json(s, input.dump());
        ensure(fork == s.fork && encode(s, value) == expected, "bootstrap JSON differs from SSZ");
        return;
    }
    auto single = read_light_updates_json(s, input.dump());
    ensure(single.size() == 1 && single.front().first == s.fork &&
               narrow(s, single.front().second, type) == expected,
           "update JSON differs from SSZ");
    if (type == full)
        ensure(read_light_updates_json(s, J::array({input}).dump()) == single,
               "one-element update array differs from single wrapper");
}

usize vectors(const fs::path &root) {
    usize total = 0;
    for (bool minimal : {true, false})
        for (auto fork : FORKS) {
            if (fork < Fork::Altair || fork > Fork::Heze)
                continue;
            const Spec s(minimal, fork);
            auto base = root / (minimal ? "minimal" : "mainnet") / names[usize(fork)] / "ssz_static";
            for (auto type : {bootstrap, full, finality, optimistic}) {
                auto dir = base / type;
                std::vector<fs::path> cases;
                for (const auto &group : fs::directory_iterator(dir))
                    if (group.is_directory())
                        for (const auto &entry : fs::directory_iterator(group.path()))
                            if (entry.is_directory())
                                cases.push_back(entry.path());
                if (cases.size() != (minimal ? 123u : 5u))
                    throw Invalid("unexpected vector count at " + dir.string());
                std::ranges::sort(cases);
                for (const auto &path : cases) {
                    try {
                        check(s, type, path);
                    } catch (const std::exception &e) {
                        throw Invalid(path.string() + ": " + e.what());
                    }
                    ++total;
                }
            }
        }
    ensure(total == 4096, "unexpected light-client vector coverage");
    return total;
}

void rejects(auto action, const char *why) {
    try {
        action();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid(why);
}

void boundaries(const fs::path &minimal) {
    // Use 16 different full updates per fork. Static vector slots are
    // arbitrary, so the wrapper version alone selects each wire schema.
    const Spec s(true);
    J batch = J::array();
    std::vector<std::pair<Fork, Buffer>> expected;
    for (auto fork : FORKS) {
        if (fork < Fork::Altair || fork > Fork::Heze)
            continue;
        auto base = minimal / names[usize(fork)] / "ssz_static" / full / "ssz_random";
        for (unsigned i = 0; i < 16; ++i) {
            auto dir = base / ("case_" + std::to_string(i));
            batch.push_back(wrapper(fork, dir));
            expected.emplace_back(fork, read_file(dir / "serialized.ssz_snappy"));
        }
    }
    auto updates = read_light_updates_json(s, batch.dump());
    ensure(updates.size() == 128 && updates.size() == expected.size(), "wrong maximum update count");
    for (usize i = 0; i < updates.size(); ++i) {
        const auto &[fork, bytes] = expected[i];
        ensure(updates[i].first == fork && encode(s.at(fork), updates[i].second) == bytes,
               "mixed-fork update array reordered or decoded incorrectly");
    }
    auto invalid = [&](const J &body, const char *why) {
        rejects([&] { read_light_updates_json(s, body.dump()); }, why);
    };
    invalid(J::array(), "accepted empty update array");
    const auto first = batch.front();
    batch.push_back(first);
    invalid(batch, "accepted 129 updates");
    auto unsupported = first;
    unsupported["version"] = "phase0";
    invalid(unsupported, "accepted pre-Altair update");
    unsupported = batch.at(127);
    unsupported["version"] = "izar";
    invalid(unsupported, "accepted Izar update");
    auto example = [&](std::string_view type) {
        return wrapper(Fork::Deneb, minimal / "deneb/ssz_static" / type / "ssz_random/case_0");
    };
    for (auto type : {finality, optimistic}) {
        auto partial = example(type);
        invalid(J::array({partial}), "accepted abbreviated update array");
        invalid(J::array({first, partial}), "accepted abbreviated update after full update");
    }

    const auto update = example(full);
    auto bad = update;
    bad["data"]["attested_header"]["execution"]["base_fee_per_gas"] =
        "115792089237316195423570985008687907853269984665640564039457584007913129639936"; // 2^256
    invalid(bad, "accepted uint256 base fee overflow");
    bad = update;
    bad["data"]["signature_slot"] = "18446744073709551616";
    invalid(bad, "accepted uint64 slot overflow");
    bad = update;
    bad["data"]["signature_slot"] = 42;
    invalid(bad, "accepted unquoted slot");
    bad = update;
    bad["data"]["attested_header"]["beacon"]["body_root"] = std::string(64, '0');
    invalid(bad, "accepted bytes without 0x prefix");
    {
        auto committee = update;
        auto &item = committee["data"]["next_sync_committee"]["pubkeys"].at(0);
        const auto key = "0xAb" + std::string(93, '0') + "F";
        item = key;
        auto decoded = read_light_updates_json(s, committee.dump());
        const auto &first_key = decoded.at(0).second.next_sync_committee.pubkeys.at(0);
        ensure(first_key[0] == 0xab && first_key[47] == 0x0f, "wrong mixed-case key bytes");
        item = key.substr(0, key.size() - 1);
        invalid(committee, "accepted odd-length key");
        item = key + "00";
        invalid(committee, "accepted oversized key");
        item = "0xG" + key.substr(3);
        invalid(committee, "accepted invalid high nibble");
        item = key.substr(0, key.size() - 1) + "g";
        invalid(committee, "accepted invalid low nibble");
        item = key.substr(0, key.size() - 2) + "\xc3\xa9";
        invalid(committee, "accepted non-ASCII key bytes");
        item = 123;
        invalid(committee, "accepted numeric key");
    }
    {
        auto committee = update;
        auto &keys = committee["data"]["next_sync_committee"]["pubkeys"];
        const auto original = keys;
        keys.push_back(original.front());
        invalid(committee, "accepted oversized committee");
        keys = J::array();
        invalid(committee, "accepted empty committee");
        keys = original;
        keys.back() = J::array({original.back()});
        invalid(J::array({update, committee}), "accepted nested key in later committee");
        keys.back() = J::object();
        invalid(committee, "accepted object as committee key");
        keys = J{{"bytes", J::array()}, {"subtype", nullptr}};
        invalid(committee, "accepted binary placeholder instead of a key array");

        // Compare decoded member names, including JSON escapes, before
        // packing the array. A second spelling cannot replace the first.
        auto escaped = update.dump();
        auto at = escaped.find(R"("pubkeys")");
        escaped.replace(at, 9, R"("pub\u006beys")");
        ensure(read_light_updates_json(s, escaped) == read_light_updates_json(s, update.dump()),
               "escaped committee name changed decoded keys");
        escaped.insert(at, R"("pubkeys":)" + original.dump() + ",");
        rejects([&] { read_light_updates_json(s, escaped); }, "accepted duplicate committee arrays");
    }
    bad = update;
    bad["data"]["sync_aggregate"]["sync_committee_bits"] = "0x00";
    invalid(bad, "accepted short committee bits");
    bad = update;
    bad["data"]["finality_branch"].erase(0);
    invalid(bad, "accepted short finality branch");
    bad = update;
    bad["data"].erase("next_sync_committee_branch");
    invalid(bad, "accepted incomplete next committee");
    bad = update;
    bad["version"] = "unknown";
    invalid(bad, "accepted unknown version");
    auto duplicate = update.dump();
    duplicate.insert(duplicate.find(R"("signature_slot")"), R"("signature_slot":"1",)");
    rejects([&] { read_light_updates_json(s, duplicate); }, "accepted duplicate nested key");
    rejects([&] { read_light_updates_json(s, "["); }, "accepted truncated JSON");
    auto trailing = update.dump() + '\0' + "[]";
    rejects([&] { read_light_updates_json(s, trailing); }, "accepted data after NUL");
    rejects([&] { read_light_updates_json(s, std::string(30, '[') + std::string(30, ']')); },
            "accepted excessive nesting");
    rejects([&] { read_light_updates_json(s, std::string(max_light_json_bytes + 1, ' ')); },
            "accepted oversized response");

    auto boot = example(bootstrap);
    rejects([&] { read_light_bootstrap_json(s, J::array({boot}).dump()); }, "accepted bootstrap array");
    boot["data"]["current_sync_committee"]["pubkeys"].erase(0);
    rejects([&] { read_light_bootstrap_json(s, boot.dump()); }, "accepted short bootstrap committee");
}
} // namespace

int main(int argc, char **argv) {
    if (argc != 2) {
        std::cerr << "usage: light-json-test TESTS\n";
        return 2;
    }
    try {
        const fs::path root = argv[1];
        auto count = vectors(root);
        boundaries(root / "minimal");
        std::cout << count << " light-client JSON/SSZ vectors passed (1024 per type)\n"
                  << "Mixed-fork array and malformed-input checks passed\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
