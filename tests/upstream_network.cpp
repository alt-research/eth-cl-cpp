// SPDX-License-Identifier: GPL-3.0-only
// Test-only line interface. The adapter supplies wire inputs and checks results.
#include "cl/light.hpp"
#include "cl/reqresp.hpp"
#include "cl/topics.hpp"
#include <iostream>
#include <json.hpp>

namespace {
using namespace cl;
using Json = nlohmann::json;
using enum rpc::Protocol;

Json topic(const Json &row) {
    auto name = row.at("topic").get<std::string>();
    auto t = wire::Topic::parse(name);
    ensure(t.name() == name, "topic roundtrip");
    if (row.contains("epoch")) {
        // Subscription controls use a real fork digest instead of the placeholders
        // in the upstream topic syntax tests.
        Spec s;
        auto epoch = row.at("epoch").get<u64>();
        s.fork = s.fork_at(epoch);
        wire::Topic{fork_digest(s, epoch, {}), t.kind, t.subnet}.validate(s, epoch, {});
    }
    using K = wire::Kind;
    constexpr std::pair<K, std::string_view> kinds[]{{K::Block, "Block"},
                                                     {K::Aggregate, "Aggregate"},
                                                     {K::Exit, "Exit"},
                                                     {K::ProposerSlashing, "ProposerSlashing"},
                                                     {K::AttesterSlashing, "AttesterSlashing"},
                                                     {K::Change, "Change"},
                                                     {K::Contribution, "Contribution"},
                                                     {K::LightFinality, "LightFinality"},
                                                     {K::LightOptimistic, "LightOptimistic"},
                                                     {K::Blob, "Blob"},
                                                     {K::Column, "Column"},
                                                     {K::Vote, "Vote"},
                                                     {K::SyncMessage, "SyncMessage"}};
    for (auto [kind, label] : kinds)
        if (t.kind == kind)
            return Json::array({label, t.subnet, hex(t.digest)});
    throw std::runtime_error("unmapped upstream topic");
}

Json method(std::string_view id) {
    auto p = rpc::protocol(id);
    ensure(rpc::id(p) == id, "protocol roundtrip");
    const std::pair<rpc::Protocol, std::string_view> names[]{{StatusV1, "StatusV1"},
                                                             {StatusV2, "StatusV2"},
                                                             {BlocksByRange, "BlocksByRange"},
                                                             {BlocksByRoot, "BlocksByRoot"},
                                                             {BlobsByRange, "BlobsByRange"},
                                                             {BlobsByRoot, "BlobsByRoot"},
                                                             {PayloadsByRange, "PayloadsByRange"},
                                                             {PayloadsByRoot, "PayloadsByRoot"},
                                                             {LightFinality, "LightFinality"},
                                                             {LightOptimistic, "LightOptimistic"},
                                                             {LightUpdates, "LightUpdates"},
                                                             {LightBootstrap, "LightBootstrap"}};
    for (auto [protocol, name] : names)
        if (p == protocol)
            return Json::array({name, rpc::has_context(p)});
    throw std::runtime_error("unmapped upstream method");
}

Json status_fields(const wire::Status &s) {
    return Json::array({hex(s.fork_digest), hex(s.finalized_root), s.finalized_epoch, hex(s.head_root),
                        s.head_slot, s.earliest_available_slot.has_value()});
}

Json response(const Json &row, View bytes) {
    Spec s;
    rpc::Request q{rpc::protocol(row.at("id").get<std::string>())};
    if (q.method == Ping)
        q.params = u64(0);
    if (q.method == StatusV1)
        q.params = wire::Status{};
    rpc::Response reader(s, {}, q);
    usize budget = row.value("budget", usize(1024)), remaining = budget;
    Buffer raw;
    auto size = bytes.size();
    rpc::Chunk chunk;
    try {
        chunk = reader.read(bytes, {&remaining, &raw});
    } catch (const Invalid &) {
        ensure(bytes.size() == size && remaining == budget && raw.empty(),
               "failed read changed outputs");
        throw;
    }
    if (!bytes.empty())
        reader.read(bytes); // A unary RPC must reject any extra response.
    reader.finish();
    ensure(raw.size() <= budget && remaining == budget - raw.size(), "wrong response byte accounting");

    Json value;
    u8 code = 0;
    if (auto error = std::get_if<rpc::Error>(&chunk)) {
        ensure(raw.empty(), "error returned data");
        code = error->code;
        raw = error->message;
        value = std::string(raw.begin(), raw.end());
    } else if (q.method == Ping)
        value = std::get<u64>(chunk);
    else if (q.method == MetadataV2) {
        auto &m = std::get<wire::Metadata>(chunk);
        value = Json::array({m.seq_number, hex(m.attnets), m.syncnets});
    } else
        value = status_fields(std::get<wire::Status>(chunk));

    // Peers may choose compressed or uncompressed frames. Compare the
    // response code and complete re-encoded payload after unframing.
    rpc::Response writer(s, {}, q);
    auto encoded = writer.write(chunk);
    writer.finish();
    ensure(!encoded.empty() && encoded[0] == code &&
               wire::request(View(encoded).subspan(1), raw.size(), raw.size()) == raw,
           "response roundtrip");
    return Json::array({code, value});
}

Json run(const Json &row) {
    auto op = row.at("op").get<std::string>();
    if (op == "topic")
        return topic(row);
    if (op == "method")
        return method(row.at("id").get<std::string>());
    auto data = unhex(row.at("data").get<std::string>());
    if (op == "response")
        return response(row, data);
    if (op == "request") {
        Spec s;
        auto q = rpc::Request::read(s, rpc::protocol(row.at("id").get<std::string>()), data);
        if (q.method == Ping)
            return std::get<u64>(q.params);
        auto status = std::get<wire::Status>(q.params);
        if (row.value("check_peer", false))
            rpc::check_peer(s, {}, 0, status);
        return status_fields(status);
    }
    if (op == "checksum")
        return wire::checksum(data);
    if (op == "unframe") {
        View input = data;
        auto raw = wire::unframe(input, row.at("size").get<usize>());
        ensure(input.empty(), "trailing frame bytes");
        return hex(raw);
    }
    if (op == "gossip_id") {
        Spec s;
        s.fork = s.fork_at(row.at("epoch").get<u64>());
        s.max_payload_size = row.value("limit", s.max_payload_size);
        return hex(wire::gossip_id(s, row.at("topic").get<std::string>(), data));
    }
    throw std::runtime_error("unknown operation");
}
} // namespace

int main() {
    try {
        for (std::string line; std::getline(std::cin, line);) {
            try {
                std::cout << run(Json::parse(line)).dump() << '\n';
            } catch (const cl::Invalid &error) {
                std::cout << Json{{"invalid", error.what()}}.dump() << '\n';
            }
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
