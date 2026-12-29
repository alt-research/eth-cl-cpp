// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light.hpp"
#include "cl/io.hpp"
#include <charconv>
namespace cl {
namespace {
using Text = std::string_view;
// Only the scalar and sequence forms used by the pinned fixture release.
Text value(Text row, std::string key) {
    auto pos = row.find(key + ":");
    ensure(pos != row.npos, "fixture field missing");
    auto start = row.find_first_not_of(" \t\n\r'\"", pos + key.size() + 1);
    ensure(start != row.npos, "empty fixture field");
    return row.substr(start, row.find_first_of(" \n\t\r,'\"}", start) - start);
}
u64 integer(Text row, std::string key) {
    auto v = value(row, key);
    u64 n = 0;
    auto r = std::from_chars(v.data(), v.data() + v.size(), n);
    ensure(r.ec == std::errc{} && r.ptr == v.data() + v.size(), "bad number in vector");
    return n;
}
template <usize N = 32> Bytes<N> fixed(Text row, std::string key) {
    auto b = unhex(value(row, key));
    ensure(b.size() == N, "bad fixed-length field in vector");
    Bytes<N> out;
    std::copy_n(b.begin(), N, out.begin());
    return out;
}
void check_proof(const Spec &s, const fs::path &path) {
    const auto yaml = text(path / "proof.yaml");
    const auto file = read_file(path / "object.ssz_snappy");
    const auto name = path.filename().string();
    Proof proof;
    Root expected;
    if (path.parent_path().filename() == "BeaconState") {
        auto st = decode<BeaconState>(s, file);
        proof = state_proof(s, st,
                            name.starts_with("current") ? 22
                            : name.starts_with("next")  ? 23
                                                        : 20);
        expected = hash_tree_root(s, st);
    } else {
        auto body = decode<BeaconBlockBody>(s, file);
        if (name.starts_with("execution"))
            proof = execution_proof(s, body);
        else if (name.starts_with("blob_kzg_commitments"))
            proof = commitments_proof(s, body, {});
        else
            proof = commitments_proof(s, body, 0);
        expected = hash_tree_root(s, body);
    }
    ensure(proof.index == integer(yaml, "leaf_index") && proof.leaf == fixed(yaml, "leaf"),
           "wrong proof leaf");
    auto pos = yaml.find("branch:");
    for (const auto &item : proof.branch) {
        pos = yaml.find("0x", pos);
        ensure(pos != yaml.npos && yaml.substr(pos, 66) == hex(item), "proof sibling mismatch");
        pos += 66;
    }
    ensure(yaml.find("0x", pos) == yaml.npos && proof.verifies(expected), "proof did not verify");
    proof.leaf.front() ^= 1;
    ensure(!proof.verifies(expected), "corrupt proof accepted");
}
void check_ranking(const Spec &s, const fs::path &path) {
    auto count = integer(text(path / "meta.yaml"), "updates_count");
    ensure(count >= 2, "not enough updates");
    std::vector<LightClientUpdate> previous;
    for (usize i = 0; i < count; ++i) {
        auto data = read_file(path / ("updates_" + std::to_string(i) + ".ssz_snappy"));
        auto update = decode<LightClientUpdate>(s, data);
        for (const auto &old : previous)
            ensure(better_update(s, old, update) && !better_update(s, update, old),
                   "wrong update order");
        previous.push_back(std::move(update));
    }
}
void check_head(const Spec &s, Text row, const LightHead &h) {
    ensure(integer(row, "slot") == h.beacon.slot, "light header slot mismatch");
    ensure(fixed(row, "beacon_root") == hash_tree_root(s, h.beacon), "light header root mismatch");
    if (row.find("execution_root:") != row.npos)
        ensure(fixed(row, "execution_root") == h.execution, "light execution root mismatch");
}
void check_sync(const Spec &s, const fs::path &path) {
    auto meta = text(path / "meta.yaml");
    auto genesis = fixed(meta, "genesis_validators_root"), trusted = fixed(meta, "trusted_block_root");
    auto schema = s.at(digest_fork(s, fixed<4>(meta, "bootstrap_fork_digest"), genesis));
    auto bootstrap = decode<LightClientBootstrap>(schema, read_file(path / "bootstrap.ssz_snappy"));
    LightStore store(schema, genesis, trusted, bootstrap);
    auto steps = text(path / "steps.yaml");
    usize count = 0;
    for (auto start = steps.find("- "); start != steps.npos;) {
        auto next = steps.find("\n- ", start);
        auto row = Text(steps).substr(start, next - start);
        if (row.starts_with("- process_update:")) {
            auto fork = digest_fork(s, fixed<4>(row, "update_fork_digest"), genesis);
            auto key = value(row, "    update");
            auto data = read_file(path / (std::string(key) + ".ssz_snappy"));
            auto update = decode<LightClientUpdate>(s.at(fork), data);
            auto now = integer(row, "current_slot");
            if (!count) {
                update.sync_aggregate.sync_committee_signature[0] ^= 1;
                bool rejected = false;
                try {
                    store.apply(fork, update, now);
                } catch (const Invalid &) {
                    rejected = true;
                }
                ensure(rejected, "bad light client signature accepted");
                update.sync_aggregate.sync_committee_signature[0] ^= 1;
            }
            store.apply(fork, update, now);
        } else if (row.starts_with("- force_update:"))
            store.timeout(integer(row, "current_slot"));
        else if (row.starts_with("- upgrade_store:")) {
            // Normalized headers and committees do not change on schema upgrades.
            auto v = fixed<4>(row, "store_fork_version");
            ensure(std::find(s.versions.begin(), s.versions.end(), v) != s.versions.end(),
                   "unknown upgrade");
        } else
            throw Invalid("unknown light client action");
        auto a = row.find("finalized_header:"), b = row.find("optimistic_header:");
        ensure(a < b && b != row.npos, "missing light client checks");
        check_head(s, row.substr(a, b - a), store.finalized());
        check_head(s, row.substr(b), store.optimistic());
        ++count;
        start = next == steps.npos ? next : next + 1;
    }
    ensure(count > 0, "empty update sequence");
}
} // namespace
void check_light(Spec s, const fs::path &path, const std::string &handler) {
    if (fs::exists(path / "config.yaml"))
        configure(s, path / "config.yaml");
    if (handler == "single_merkle_proof")
        check_proof(s, path);
    else if (handler == "update_ranking")
        check_ranking(s, path);
    else if (handler == "sync")
        check_sync(s, path);
    else
        throw Invalid("unknown proof handler");
}
} // namespace cl
