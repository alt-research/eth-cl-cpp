// SPDX-License-Identifier: GPL-3.0-only
#include "cl/range_sync.hpp"
#include "cl/light.hpp"

namespace cl {
namespace {
struct Block {
    u64 slot;
    Buffer bytes;
};
struct Envelope {
    u64 slot;
    Root root;
    Buffer bytes{};
};
} // namespace

RangeSyncResult sync_range(const Spec &spec, BeaconState state, const Root &trusted_state,
                           RangeTarget target, const RangeExchange &exchange,
                           const RangeSyncOptions &settings) {
    using enum rpc::Protocol;
    ensure(exchange && target.slot > state.slot && spec.slots_per_epoch, "invalid range sync target");
    ensure(settings.slots_per_request && settings.slots_per_request <= 128 && settings.max_gap &&
               settings.max_buffered_bytes && settings.max_buffered_bytes <= (256u << 20) &&
               spec.max_payload_size && spec.max_payload_size <= (64u << 20),
           "invalid range sync bounds");
    ensure(!settings.notify || settings.execute, "range fork choice requires execution validation");
    ensure(settings.output.extension() != ".ssz_snappy", "range checkpoint is uncompressed SSZ");
    const auto network = spec.at(spec.fork_at(target.slot / spec.slots_per_epoch));
    auto limit =
        network.has(Fork::Deneb) ? network.max_request_blocks_deneb : network.max_request_blocks;
    ensure(limit && (!network.has(Fork::Gloas) || network.max_request_payloads),
           "empty protocol request limit");

    Options opts;
    opts.source = "reqresp"; // Recheck a resumed bid and delay fork choice until a verified child.
    opts.quiet = true;
    opts.max_gap = settings.max_gap;
    opts.output = settings.output;
    opts.archive_dir = settings.archive_dir;
    opts.update_forkchoice = bool(settings.notify);
    Chain chain(spec, state, opts);
    ensure(chain.root == trusted_state, "range trusted state root mismatch");
    chain.execute = settings.execute;
    chain.notify = settings.notify;

    usize calls = 0, peak = 0;
    auto request = [&](rpc::Request q, auto consume) {
        auto bytes = q.write(network);
        rpc::Response response(network, state.genesis_validators_root, q);
        ++calls;
        exchange(q.method, bytes, [&](View packet) {
            auto max = network.max_payload_size;
            ensure(packet.size() <= max + max / 6 + 64, "oversize response frame");
            auto reply = response.read(packet);
            ensure(packet.empty(), "trailing range response bytes");
            if (auto error = std::get_if<rpc::Error>(&reply))
                throw Invalid("range peer returned error " + std::to_string(error->code));
            consume(reply);
        });
        response.finish();
    };

    std::optional<wire::Status> advertised;
    if (settings.check_status) {
        // The simulated wall clock is the selected tip, including across forks.
        // The requester only retains the trusted anchor, without a signed block.
        const auto epoch = target.slot / spec.slots_per_epoch;
        const auto &genesis = state.genesis_validators_root;
        const auto &cp = state.finalized_checkpoint;
        auto method = network.has(Fork::Fulu) ? StatusV2 : StatusV1;
        wire::Status local{fork_digest(network, epoch, genesis), cp.root, cp.epoch, chain.head,
                           state.latest_block_header.slot,       {}};
        if (method == StatusV2)
            local.earliest_available_slot = state.slot + 1;
        request({method, local}, [&](const rpc::Chunk &chunk) {
            const auto &remote = std::get<wire::Status>(chunk);
            std::optional<Root> known;
            if (remote.finalized_epoch == cp.epoch)
                known = cp.root;
            else if (!remote.finalized_epoch)
                known = Root{};
            rpc::check_peer(network, genesis, epoch, remote, known);
            ensure(
                remote.head_root == target.block && remote.head_slot == target.slot &&
                    remote.finalized_epoch >= cp.epoch &&
                    (!remote.earliest_available_slot || *remote.earliest_available_slot <= target.slot),
                "range peer does not advertise selected target");
            advertised = remote;
        });
    }
    u64 cursor = state.slot;
    while (cursor < target.slot) {
        // Empty replies only advance the search cursor. A subsequent parent
        // link and the trusted target must still account for all missed slots.
        auto gap = cursor - state.slot;
        ensure(gap < settings.max_gap, "range gap exceeds limit");
        auto count =
            std::min({limit, settings.slots_per_request, settings.max_gap - gap, target.slot - cursor});
        usize buffered = 0;
        auto save = [&](const auto &value, u64 slot) {
            auto fork = network.at(network.fork_at(slot / network.slots_per_epoch));
            auto data = encode(fork, value);
            ensure(data.size() <= settings.max_buffered_bytes - buffered,
                   "range sync buffer limit exceeded");
            buffered += data.size();
            peak = std::max(peak, buffered);
            return data;
        };
        std::vector<Block> blocks;
        std::vector<Envelope> needs;
        auto parent_slot = state.slot;
        auto parent_bid = state.latest_execution_payload_bid.block_hash;
        bool outstanding =
            chain.step.s.has(Fork::Gloas) &&
            (chain.blocks || (state.latest_block_header.slot && parent_bid != state.latest_block_hash));
        request(
            {BlocksByRange, wire::BlocksByRange{cursor + 1, count, 1}}, [&](const rpc::Chunk &reply) {
                auto &block = std::get<SignedBeaconBlock>(reply);
                auto &b = block.message;
                ensure(!blocks.empty() || b.parent_root == chain.head, "disconnected range response");
                if (b.slot == target.slot)
                    ensure(b.state_root == target.state && hash_tree_root(network, b) == target.block,
                           "range target mismatch");
                // These are download hints only. Chain rechecks the
                // dependency and the full signed transition in order.
                auto &bid = b.body.signed_execution_payload_bid.message;
                if (outstanding && bid.parent_block_hash == parent_bid)
                    needs.push_back({parent_slot, b.parent_root});
                parent_slot = b.slot;
                parent_bid = bid.block_hash;
                outstanding = network.fork_at(b.slot / network.slots_per_epoch) >= Fork::Gloas;
                blocks.push_back({b.slot, save(block, b.slot)});
            });
        if (blocks.empty()) {
            cursor += count;
            continue;
        }
        // A peer may stop after an initial prefix. Restart just after its
        // last response rather than assuming the rest of the slots were empty.
        cursor = blocks.back().slot;
        auto receive = [&](const rpc::Chunk &reply) {
            auto &payload = std::get<SignedExecutionPayloadEnvelope>(reply);
            auto slot = payload.message.payload.slot_number;
            auto it = std::ranges::lower_bound(needs, slot, {}, &Envelope::slot);
            ensure(it != needs.end() && it->slot == slot &&
                       it->root == payload.message.beacon_block_root && it->bytes.empty(),
                   "unexpected envelope in range response");
            it->bytes = save(payload, slot);
        };
        // Canonical range replies can omit the terminal bid. Fetch it by
        // root, along with any parent envelopes omitted by a partial reply.
        if (!needs.empty() && needs.back().slot - needs.front().slot < network.max_request_payloads)
            request({PayloadsByRange,
                     rpc::Range{needs.front().slot, needs.back().slot - needs.front().slot + 1}},
                    receive);
        if (cursor == target.slot && outstanding)
            needs.push_back({cursor, target.block});
        rpc::Roots missing;
        for (auto &item : needs)
            if (item.bytes.empty()) {
                missing.push_back(item.root);
                if (missing.size() == network.max_request_payloads) {
                    request({PayloadsByRoot, std::move(missing)}, receive);
                    missing.clear();
                }
            }
        if (!missing.empty())
            request({PayloadsByRoot, std::move(missing)}, receive);
        for (auto &item : needs)
            ensure(!item.bytes.empty(), "required range envelope unavailable");

        usize next = 0;
        chain.fetch = [&](u64 slot, const Root &root) {
            ensure(next < needs.size() && needs[next].slot == slot && needs[next].root == root,
                   "missing checked range dependency");
            return std::move(needs[next++].bytes);
        };
        for (auto &block : blocks)
            chain.apply(block.bytes, block.slot);
        if (cursor == target.slot)
            chain.finish();
        ensure(next == needs.size(), "unconsumed range envelope");
        chain.fetch = {};
    }
    ensure(state.slot == target.slot && chain.head == target.block && chain.root == target.state,
           "range target mismatch");
    if (advertised)
        ensure(state.finalized_checkpoint.epoch == advertised->finalized_epoch &&
                   state.finalized_checkpoint.root == advertised->finalized_root,
               "advertised finality disagrees with replay");
    chain.persist();
    return {std::move(state), chain.blocks, chain.verified_envelopes, calls, peak};
}
} // namespace cl
