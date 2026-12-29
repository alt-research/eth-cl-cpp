// SPDX-License-Identifier: GPL-3.0-only
#include "cl/archive_req.hpp"
#include "cl/node.hpp"
#include "cl/light.hpp"
#include "cl/execution.hpp"
#include <charconv>
#include <fstream>

namespace cl {
namespace {
Buffer bounded_read(const fs::path &path, u64 limit) {
    ensure(fs::is_regular_file(fs::symlink_status(path)), "expected regular archive file");
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    auto size = in.tellg();
    ensure(size > 0 && u64(size) <= std::min<u64>(UINT32_MAX, limit), "bad archive object size");
    Buffer bytes(static_cast<usize>(size));
    ensure(bool(in.seekg(0).read(reinterpret_cast<char *>(bytes.data()), size)),
           "cannot read archived object");
    return bytes;
}
std::string line(std::ifstream &in) {
    char data[512];
    in.getline(data, sizeof(data));
    ensure(in.good() && std::strlen(data) + 1 == usize(in.gcount()), "invalid archive manifest line");
    return data;
}
template <usize N> std::array<std::string, N> fields(std::ifstream &in) {
    auto raw = line(in);
    std::array<std::string, N> result;
    usize start = 0;
    for (usize i = 0; i < N; ++i) {
        auto end = raw.find('\t', start);
        ensure((end == std::string::npos) == (i + 1 == N), "wrong archive field count");
        result[i] = raw.substr(start, end - start);
        start = end + 1;
    }
    return result;
}
std::string padded(u64 slot) {
    auto raw = std::to_string(slot);
    return std::string(20 - raw.size(), '0') + raw;
}
u64 number(const std::string &s) {
    u64 n = 0;
    auto result = std::from_chars(s.data(), s.data() + s.size(), n);
    ensure(result.ec == std::errc{} && std::to_string(n) == s, "invalid archive slot");
    return n;
}
u64 min_block_epochs(const Spec &s) {
    // compute_min_epochs_for_block_requests, including EIP-8061 from Gloas.
    auto quotient = s.churn_limit_quotient;
    if (s.has(Fork::Gloas)) {
        auto exits = multiply(3, s.churn_limit_quotient_gloas);
        auto consolidations = s.consolidation_churn_limit_quotient;
        quotient = scale(exits, consolidations, add(exits, multiply(2, consolidations)));
    }
    return add(s.min_validator_withdrawability_delay, quotient / 2);
}
} // namespace
Buffer ArchiveResponder::File::load(u64 limit) const {
    auto data = bounded_read(path, limit);
    ensure(sha256(data) == digest, "archive data changed after verification");
    return data;
}

ArchiveResponder::ArchiveResponder(Spec spec, BeaconState state, const Root &trusted_state,
                                   const Root &selected_head, std::span<const fs::path> ranges,
                                   const Replay &replay, std::optional<u64> current_slot)
    : network(spec), genesis(state.genesis_validators_root), anchor(state.slot) {
    ensure(!ranges.empty(), "no archive ranges selected");
    Options options;
    options.quiet = true;
    Chain chain(spec, state, options);
    ensure(chain.root == trusted_state, "archive trusted state root mismatch");
    auto remember = [&] {
        const auto &cp = state.finalized_checkpoint;
        const auto [it, inserted] = finalized.emplace(cp.epoch, cp.root);
        ensure(inserted || it->second == cp.root, "conflicting archive finality");
    };
    remember();
    slots.emplace(anchor, Entry{});
    roots.emplace(chain.head, anchor);
    std::string status = "none";

    // Even a valid terminal envelope does not prove its inclusion. Check all
    // available envelopes and classify the parent after its child is verified.
    auto envelope = [&](const fs::path &path, const std::string &mark) {
        if (mark != "verified") {
            ensure(!fs::exists(fs::symlink_status(path)), "unexpected archived envelope");
            return;
        }
        auto data = bounded_read(path, spec.max_payload_size);
        auto signed_payload = decode<SignedExecutionPayloadEnvelope>(chain.step.s, data);
        auto req = verify_envelope(chain.step, signed_payload, chain.head);
        ensure(execution_hash(chain.step.s, req) == req.execution_payload.block_hash,
               "archive execution hash mismatch");
        auto &file = slots.at(state.slot).envelope;
        auto digest = sha256(data);
        ensure(file.path.empty() || file.digest == digest, "conflicting archived envelope");
        file = {path, digest};
    };
    for (auto &range : ranges) {
        auto dir = fs::absolute(range);
        if (dir.filename().empty())
            dir = dir.parent_path();
        for (auto &path : {dir.parent_path(), dir, dir / "blocks", dir / "envelopes"})
            ensure(fs::is_directory(fs::symlink_status(path)), "invalid archive directory");
        auto manifest = dir / "manifest.tsv";
        ensure(dir.parent_path().filename() == "ranges" &&
                   fs::is_regular_file(fs::symlink_status(manifest)),
               "expected a published archive range");
        std::ifstream in(manifest);
        auto [tag, at, block, root, marker, engine] = fields<6>(in);
        ensure(tag == "# eth-cl-cpp-archive-v1" && number(at) == state.slot &&
                   block == hex(chain.head) && root == hex(chain.root) &&
                   (engine == "engine" || engine == "unchecked"),
               "disconnected archive anchor");
        ensure(line(in) == "slot\tblock_root\tparent_root\tstate_root\tenvelope",
               "invalid archive column header");
        if (marker != "none") {
            ensure(chain.step.s.has(Fork::Gloas) && state.slot &&
                       (marker == "verified" || marker == "skipped"),
                   "invalid archive anchor envelope");
            status = marker;
        }
        envelope(dir / "envelopes" / (at + ".ssz"), marker);
        u64 first = 0;
        while (in.peek() != std::char_traits<char>::eof()) {
            auto [raw_slot, expected, parent, post, mark] = fields<5>(in);
            auto slot = number(raw_slot);
            ensure(parent == hex(chain.head) && slot > state.slot, "invalid archive ancestry");
            auto path = dir / "blocks" / (padded(slot) + ".ssz");
            auto data = bounded_read(path, spec.max_payload_size);
            auto previous = state.slot;
            auto bid = state.latest_execution_payload_bid.block_hash;
            const bool has_bid = chain.step.s.has(Fork::Gloas);
            chain.apply(data, slot);
            remember();
            ensure(expected == hex(chain.head) && post == hex(chain.root), "archive root mismatch");
            // A starting checkpoint may have no local envelope. Its signed
            // child still tells us whether the anchor's bid was selected.
            const bool included = has_bid && state.latest_execution_payload_bid.parent_block_hash == bid;
            slots.at(previous).included = included;
            if (status != "none") {
                // A verified terminal from a previous range can still be
                // skipped. Inside one range the manifest records that skip.
                ensure(status == "verified" ? included || (!first && marker == "none")
                                            : status == "skipped" && !included,
                       "archive envelope disagrees with verified child");
            }
            ensure(roots.emplace(chain.head, slot).second, "repeated archive block");
            auto &entry = slots[slot];
            entry.block = {path, sha256(data)};
            const auto &rewards = chain.step.block_rewards;
            ensure(rewards.has_value() == chain.step.s.has(Fork::Altair) &&
                       (!rewards || rewards->proposer_index == state.latest_block_header.proposer_index),
                   "archive block reward mismatch");
            // Replay verified the consensus transition. A manifest's Engine
            // marker does not establish local execution validity.
            entry.rewards = {rewards,
                             chain.step.s.has(Fork::Bellatrix) && chain.step.is_merge_complete()};
            ensure(chain.step.s.has(Fork::Gloas)
                       ? mark == "verified" || mark == "skipped" || mark == "pending"
                       : mark == "none",
                   "invalid archive envelope marker");
            envelope(dir / "envelopes" / (raw_slot + ".ssz"), mark);
            if (replay)
                replay(chain.step.s, state, chain.head, data);
            status = mark;
            if (!first)
                first = slot;
        }
        ensure(in.eof() && !in.bad() && first && status != "skipped" &&
                   dir.filename() == padded(first) + "-" + padded(state.slot) + "-" + hex(chain.head),
               "invalid archive range boundary");
    }
    chain.finish();
    ensure(chain.head == selected_head, "wrong selected archive head");
    clock_slot = current_slot.value_or(state.slot);
    ensure(clock_slot >= state.slot, "current slot precedes archive head");
    const auto epoch = clock_slot / spec.slots_per_epoch;
    network = chain.step.s.at(spec.fork_at(epoch));
    // The negotiation clock never advances the replayed state or its head.
    // The anchor is an SSZ state and has no signed block to advertise.
    advertised = {fork_digest(network, epoch, genesis),
                  state.finalized_checkpoint.root,
                  state.finalized_checkpoint.epoch,
                  chain.head,
                  state.slot,
                  std::next(slots.begin())->first};
}

void ArchiveResponder::respond(rpc::Protocol method, View request,
                               const std::function<void(View)> &send) const {
    using enum rpc::Protocol;
    if (method == StatusV1 || method == StatusV2) {
        auto query = rpc::Request::read(network, method, request);
        const auto &remote = std::get<wire::Status>(query.params);
        auto epoch = clock_slot / network.slots_per_epoch;
        std::optional<Root> known;
        if (auto it = finalized.find(remote.finalized_epoch); it != finalized.end())
            known = it->second;
        rpc::check_peer(network, genesis, epoch, remote, known);
        ensure(remote.finalized_epoch <= remote.head_slot / network.slots_per_epoch &&
                   remote.head_slot <= clock_slot,
               "invalid range peer head");
        auto local = advertised;
        if (method == StatusV1)
            local.earliest_available_slot.reset();
        rpc::Response response(network, genesis, query);
        send(response.write(local));
        response.finish();
        return;
    }
    const bool payload = method == PayloadsByRange || method == PayloadsByRoot;
    const bool legacy = method == BlocksByRangeV1 || method == BlocksByRootV1;
    ensure(payload || legacy || method == BlocksByRange || method == BlocksByRoot ||
               method == BlocksByHead,
           "unsupported archive protocol");
    auto query = rpc::Request::read(network, method, request);
    rpc::Response response(network, genesis, query);
    auto emit = [&](u64 slot, const Entry &entry, bool by_range) {
        const auto &file = payload ? entry.envelope : entry.block;
        if (file.path.empty() || (payload && by_range && !entry.included))
            return;
        auto spec = network.at(network.fork_at(slot / network.slots_per_epoch));
        if (legacy && spec.fork != Fork::Phase0)
            return;
        auto bytes = file.load(spec.max_payload_size);
        if (payload)
            send(response.write(decode<SignedExecutionPayloadEnvelope>(spec, bytes)));
        else
            send(response.write(decode<SignedBeaconBlock>(spec, bytes)));
    };
    if (auto head = std::get_if<rpc::Head>(&query.params)) {
        if (auto slot = block_slot(head->root)) {
            auto epoch = clock_slot / network.slots_per_epoch;
            auto oldest = saturating_sub(epoch, min_block_epochs(network));
            // Replay linked each entry to its immediate predecessor. Count
            // actual blocks across missed slots and stop before the unsigned anchor.
            auto it = slots.find(*slot);
            for (auto left = head->count; left && it != slots.begin(); --left, --it) {
                if (it->first / network.slots_per_epoch < oldest)
                    break;
                emit(it->first, it->second, false);
            }
        }
    } else if (auto ids = std::get_if<rpc::Roots>(&query.params)) {
        std::set<Root> seen;
        for (const auto &id : *ids) {
            auto it = roots.find(id);
            if (it != roots.end() && seen.insert(id).second)
                emit(it->second, slots.at(it->second), false);
        }
    } else {
        auto start = payload ? std::get<rpc::Range>(query.params).start
                             : std::get<wire::BlocksByRange>(query.params).start_slot;
        auto count = query.limit(network);
        if (anchor && (start < anchor || (start == anchor && !payload)))
            send(response.write(rpc::Error{3, {}}));
        else
            for (auto it = slots.lower_bound(start); it != slots.end() && it->first - start < count;
                 ++it)
                emit(it->first, it->second, true);
    }
    response.finish();
}
} // namespace cl
