// SPDX-License-Identifier: GPL-3.0-only
// Based on the eth-cl-rattle deposit and slashing protection crates.
#include "cl/validator.hpp"
#include "cl/io.hpp"
#include <json.hpp>
#include <charconv>
#include <set>
namespace cl {
DepositFrontier::DepositFrontier(const DepositSnapshot &snap) : count_(snap.count) {
    ensure(count_ < (u64(1) << nodes.size()) && snap.finalized.size() == usize(std::popcount(count_)),
           "invalid deposit frontier");
    usize pos = 0;
    for (usize i = nodes.size(); i-- > 0;)
        if (count_ >> i & 1)
            nodes[i] = snap.finalized[pos++];
    ensure(root() == snap.deposit_root, "wrong deposit snapshot root");
}
void DepositFrontier::append(const Root &leaf) {
    ensure(count_ + 1 < (u64(1) << nodes.size()), "deposit tree full");
    Root node = leaf;
    auto size = ++count_;
    for (usize i = 0; i < nodes.size(); ++i, size >>= 1) {
        if (size & 1) {
            nodes[i] = node;
            return;
        }
        node = pair_hash(nodes[i], node);
    }
}
Root DepositFrontier::root() const {
    Root node{};
    for (usize i = 0; i < nodes.size(); ++i)
        node = (count_ >> i & 1) ? pair_hash(nodes[i], node) : pair_hash(node, zero_hash(i));
    return pair_hash(node, number_chunk(count_));
}
DepositSnapshot DepositFrontier::snapshot(const Root &hash, u64 height) const {
    DepositSnapshot result{{}, root(), count_, hash, height};
    for (usize i = nodes.size(); i-- > 0;)
        if (count_ >> i & 1)
            result.finalized.push_back(nodes[i]);
    return result;
}
void SlashingHistory::Latest::merge(u64 n, const std::optional<Root> &r) {
    if (n > number)
        *this = {n, r};
    else if (n == number && r != signing_root)
        signing_root.reset();
}
bool SlashingHistory::Latest::allows(u64 n, const Root &r) const {
    return n > number || (n == number && signing_root == r);
}
bool SlashingHistory::record_block(const Pubkey &key, u64 slot, const Root &r) {
    auto &v = records[key];
    if (v.has_block && !v.block.allows(slot, r))
        return false;
    v.has_block = true;
    v.block = {slot, r};
    return true;
}
bool SlashingHistory::record_vote(const Pubkey &key, u64 source, u64 target, const Root &r) {
    if (source > target)
        return false;
    auto &v = records[key];
    if (v.has_vote && (source < v.source || !v.vote.allows(target, r)))
        return false;
    v.has_vote = true;
    v.source = source;
    v.vote = {target, r};
    return true;
}
namespace {
using Json = nlohmann::json;
template <usize N> Bytes<N> bytes(const Json &j) {
    auto &str = j.get_ref<const std::string &>();
    ensure(str.starts_with("0x") && str.size() == 2 + 2 * N, "invalid interchange hex");
    auto buf = unhex(str);
    Bytes<N> out;
    std::copy_n(buf.begin(), N, out.begin());
    return out;
}
u64 number(const Json &j) {
    auto &str = j.get_ref<const std::string &>();
    u64 out = 0;
    auto [p, ec] = std::from_chars(str.data(), str.data() + str.size(), out);
    ensure(ec == std::errc{} && p == str.data() + str.size(), "invalid interchange number");
    return out;
}
std::optional<Root> signing_root(const Json &j) {
    if (!j.contains("signing_root"))
        return {};
    return bytes<32>(j.at("signing_root"));
}
} // namespace
void SlashingHistory::import_json(std::string_view input) {
    try {
        // A JSON parser otherwise discards earlier values of repeated keys.
        // Never let an ambiguous file silently remove signing records.
        std::vector<std::set<std::string>> fields;
        auto file = Json::parse(input, [&](int depth, Json::parse_event_t event, Json &value) {
            using Event = Json::parse_event_t;
            ensure(depth <= 64, "interchange nesting too deep");
            if (event == Event::object_start)
                fields.emplace_back();
            else if (event == Event::key)
                ensure(fields.back().insert(value.get<std::string>()).second,
                       "duplicate interchange field");
            else if (event == Event::object_end)
                fields.pop_back();
            return true;
        });
        auto &meta = file.at("metadata");
        ensure(meta.at("interchange_format_version") == "5" &&
                   bytes<32>(meta.at("genesis_validators_root")) == genesis,
               "wrong interchange network or version");
        auto next = records;
        ensure(file.at("data").is_array(), "invalid interchange data");
        for (auto &row : file.at("data")) {
            auto &v = next[bytes<48>(row.at("pubkey"))];
            auto &blocks = row.at("signed_blocks"), &votes = row.at("signed_attestations");
            ensure(blocks.is_array() && votes.is_array(), "invalid interchange history");
            for (auto &b : blocks) {
                auto slot = number(b.at("slot"));
                auto root = signing_root(b);
                if (v.has_block)
                    v.block.merge(slot, root);
                else
                    v.block = {slot, root};
                v.has_block = true;
            }
            for (auto &a : votes) {
                v.source = std::max(v.source, number(a.at("source_epoch")));
                auto target = number(a.at("target_epoch"));
                auto root = signing_root(a);
                if (v.has_vote)
                    v.vote.merge(target, root);
                else
                    v.vote = {target, root};
                v.has_vote = true;
            }
        }
        records.swap(next);
    } catch (const Json::exception &) {
        throw Invalid("invalid slashing interchange JSON");
    }
}
std::string SlashingHistory::export_json() const {
    auto data = Json::array();
    for (auto &[key, v] : records) {
        auto blocks = Json::array(), votes = Json::array();
        if (v.has_block) {
            Json b = {{"slot", std::to_string(v.block.number)}};
            if (v.block.signing_root)
                b["signing_root"] = hex(*v.block.signing_root);
            blocks.push_back(b);
        }
        if (v.has_vote) {
            Json a = {{"source_epoch", std::to_string(v.source)},
                      {"target_epoch", std::to_string(v.vote.number)}};
            if (v.vote.signing_root)
                a["signing_root"] = hex(*v.vote.signing_root);
            votes.push_back(a);
        }
        data.push_back(
            {{"pubkey", hex(key)}, {"signed_blocks", blocks}, {"signed_attestations", votes}});
    }
    return Json{
        {"metadata", {{"interchange_format_version", "5"}, {"genesis_validators_root", hex(genesis)}}},
        {"data", data}}
        .dump();
}
} // namespace cl
