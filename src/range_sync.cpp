// SPDX-License-Identifier: GPL-3.0-only
#include "cl/range_sync.hpp"
#include "cl/column_subset.hpp"
#include "cl/light.hpp"
#include "cl/light_binary.hpp"
#include "cl/multistream.hpp"
#include "cl/sidecars.hpp"
#include "block_spool.hpp"
#include "checkpoint_file.hpp"
#include "follow_columns.hpp"

namespace cl {
namespace {
struct Block {
    u64 slot;
    Buffer bytes;
    usize blobs;
};
// Used only to plan downloads. Chain checks each signed block and
// envelope independently, including all bid fields and the parent state.
struct Hint {
    Root parent, parent_hash, bid;
    usize blobs;
    explicit Hint(const BeaconBlock &b)
        : parent(b.parent_root),
          parent_hash(b.body.signed_execution_payload_bid.message.parent_block_hash),
          bid(b.body.signed_execution_payload_bid.message.block_hash),
          blobs(b.body.blob_kzg_commitments.size()) {}
};
struct Envelope {
    u64 slot;
    Root root;
    Buffer bytes{};
};

// Restrict a request to the prefix of a clean block response that fits
// alongside the buffered SSZ. The proposer signature and exact commitments
// for each row will be checked during replay, never inferred from these hints.
struct ColumnWindow {
    struct Row {
        u64 slot;
        usize blobs;
        std::vector<DataColumnSidecar> columns;
    };
    std::vector<Row> rows;
    usize next = 0;

    void plan(const Spec &s, std::span<const Block> blocks, u64 limit, usize room) {
        ensure(!blocks.empty() && blocks.front().blobs, "missing Fulu column range block");
        for (const auto &b : blocks) {
            if (b.slot - blocks.front().slot >= limit)
                break;
            if (!b.blobs)
                continue;
            auto width = fulu_column_sidecar_width(s, b.slot, b.blobs);
            if (width > room / follow_column_count)
                break;
            room -= width * follow_column_count;
            rows.push_back({b.slot, b.blobs, {}});
            rows.back().columns.reserve(follow_column_count);
        }
        ensure(!rows.empty(), "column range requires room for one complete selection");
    }
    void add(const Spec &s, DataColumnSidecar &c) {
        auto slot = c.signed_block_header.message.slot;
        auto row = std::ranges::lower_bound(rows, slot, {}, &Row::slot);
        ensure(row != rows.end() && row->slot == slot && row->columns.size() < follow_column_count &&
                   column_dimensions(s, c, row->blobs),
               "unexpected Fulu column range response");
        row->columns.push_back(std::move(c));
    }
    void consume(const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> keys,
                 const SignedBeaconBlockHeader *header, const ColumnSelection &indices, const Kzg &kzg,
                 const ColumnSink &save) {
        ensure(header && next < rows.size() && rows[next].slot == slot,
               "wrong Fulu column range slot");
        const auto &columns = rows[next].columns;
        verify_column_subset(s, root, slot, keys, indices, columns, kzg, header);
        if (save)
            save(columns);
        if (++next == rows.size()) {
            rows.clear();
            next = 0;
        }
    }
};
} // namespace

std::optional<ColumnSelection> custody_selection(const CustodyMask &mask) {
    if (mask.count() < follow_column_count)
        return std::nullopt;
    ColumnSelection selected{};
    for (usize i = 0, n = 0; n < selected.size(); ++i)
        if (mask[i])
            selected[n++] = i;
    return selected;
}

std::optional<ColumnSelection> custody_selection(const Spec &s, Root discovery_id, u64 group_count) {
    return custody_selection(custody_mask(s, discovery_id, group_count));
}

RangeSyncResult sync_range(const Spec &spec, BeaconState state, const Root &trusted_state,
                           RangeTarget target, const RangeExchange &exchange,
                           const RangeSyncOptions &settings) {
    using enum rpc::Protocol;
    const bool native_proof = settings.peer_finality || settings.split_finality;
    const bool prove = native_proof || settings.read_finality;
    ensure(!settings.attested_head || (native_proof && !settings.notify),
           "attested head requires peer proof without Engine fork choice");
    ensure(!settings.max_attested_lag || (settings.attested_head && *settings.max_attested_lag),
           "attested lag requires attested head and a positive slot count");
    ensure(!settings.previous_attested_slot ||
               (settings.attested_head && *settings.previous_attested_slot > state.slot),
           "invalid previous attested slot");
    ensure(exchange && spec.slots_per_epoch, "invalid range sync target");
    const usize proof_count = settings.split_finality ? settings.proof_peers : 0;
    ensure(settings.split_finality || settings.proof_peers == 1,
           "proof peer count requires split finality");
    ensure(!settings.split_finality || (!settings.peer_finality && proof_count &&
                                         settings.sync_peers.size() >= proof_count),
           "split finality requires a dedicated proof peer and a block peer");
    if (prove) {
        ensure(!(native_proof && settings.read_finality) &&
                   (settings.current_slot || settings.slot_clock) && settings.post_block_state.empty() &&
                   !target.slot && target.block == Root{} && target.state == Root{},
               "signed finality requires one proof source, a clock and no explicit target");
    } else
        ensure(target.slot > state.slot, "invalid range sync target");
    ensure(settings.slots_per_request && settings.slots_per_request <= 128 && settings.max_gap &&
               settings.max_buffered_bytes && settings.max_buffered_bytes <= (256u << 20) &&
               spec.max_payload_size && spec.max_payload_size <= (64u << 20),
           "invalid range sync bounds");
    ensure(!settings.notify || settings.execute, "range fork choice requires execution validation");
    ensure(!settings.column_range_slots ||
               (settings.column_range_slots <= 128 && settings.require_columns && !settings.by_head &&
                !settings.column_source && settings.column_peers.empty()),
           "invalid --column-range-slots configuration");
    ensure(!settings.defer_reserves || settings.retry_ranges,
           "--defer-reserves requires --retry-ranges");
    ensure(!settings.retry_ranges ||
               (settings.column_range_slots && settings.range_peers.empty() &&
                settings.sync_peers.size() > proof_count),
           "--retry-ranges requires Fulu column ranges and at least two data peers");
    const auto max_peers = settings.defer_reserves && !settings.peer_custody.empty()
                               ? RangeSyncOptions::max_deferred_peers
                               : RangeSyncOptions::max_sync_peers;
    ensure(settings.sync_peers.size() <= max_peers, "too many sync peers");
    for (const auto &peer : settings.sync_peers)
        ensure(bool(peer), "missing sync exchange");
    ensure(settings.column_peers.size() <= RangeSyncOptions::max_column_peers,
           "too many range column peers");
    for (const auto &peer : settings.column_peers)
        ensure(bool(peer), "missing column exchange");
    ensure(settings.column_peers.empty() || settings.require_columns,
           "column peers require a KZG setup");
    ensure(!settings.column_source || (settings.require_columns && settings.column_peers.empty()),
           "a dedicated column source requires KZG and no column peers");
    ensure(!settings.recover_columns || settings.column_source,
           "column recovery requires a dedicated source");
    ensure(settings.head_peers.size() <= RangeSyncOptions::max_head_peers, "too many range head peers");
    ensure(settings.head_peers.empty() || settings.by_head, "head peers require by-head sync");
    for (const auto &peer : settings.head_peers)
        ensure(bool(peer), "missing head exchange");
    ensure(settings.envelope_peers.size() <= RangeSyncOptions::max_envelope_peers,
           "too many range envelope peers");
    for (const auto &peer : settings.envelope_peers)
        ensure(bool(peer), "missing envelope exchange");
    ensure(settings.range_peers.size() <= RangeSyncOptions::max_range_peers, "too many range peers");
    ensure(settings.range_peers.empty() || !settings.by_head, "range peers require forward sync");
    for (const auto &peer : settings.range_peers)
        ensure(bool(peer), "missing range exchange");
    ensure(settings.output.extension() != ".ssz_snappy", "range checkpoint is uncompressed SSZ");
    if (!settings.finalized_output.empty()) {
        const auto &file = settings.finalized_output;
        ensure(settings.attested_head && !settings.output.empty(),
               "finalized output requires attested head and candidate output");
        ensure(file.extension() != ".ssz_snappy", "range checkpoint is uncompressed SSZ");
        const auto dest = fs::weakly_canonical(fs::absolute(file));
        ensure(dest != fs::weakly_canonical(fs::absolute(settings.output)),
               "finalized and candidate output paths must differ");
        ensure(!fs::exists(fs::symlink_status(file)), "finalized checkpoint requires a new output path");
        if (!settings.archive_dir.empty()) {
            auto rel = dest.lexically_relative(fs::weakly_canonical(fs::absolute(settings.archive_dir)));
            ensure(!rel.empty() && *rel.begin() == "..", "checkpoint must be outside archive directory");
        }
    }
    // Negotiate under the trusted clock's fork and request bounds. Each
    // response still uses the fork digest and schema at its own slot.
    ensure(!settings.slot_clock || !settings.current_slot, "conflicting negotiation clocks");
    const auto now =
        settings.slot_clock ? settings.slot_clock() : settings.current_slot.value_or(target.slot);
    ensure(now >= target.slot, "current slot precedes target");
    const auto epoch = now / spec.slots_per_epoch;
    const auto network = spec.at(spec.fork_at(epoch));
    auto limit =
        network.has(Fork::Deneb) ? network.max_request_blocks_deneb : network.max_request_blocks;
    ensure(limit && (!network.has(Fork::Gloas) || network.max_request_payloads),
           "empty protocol request limit");

    Options opts;
    const auto &advertised = settings.peer_custody;
    ensure(!settings.retry_columns || (!advertised.empty() && !settings.column_range_slots),
           "by-root column retries require signed custody assignments");
    std::vector<usize> custodians;
    usize initial_custodians = 0;
    std::function<bool(const CustodyMask &)> extend_custody;
    std::optional<ColumnSelection> selection;
    if (!advertised.empty()) {
        ensure(advertised.size() == 1 + settings.sync_peers.size(), "missing peer custody assignment");
        ensure(settings.require_columns && !settings.column_indices && !settings.column_source &&
                   settings.column_peers.empty() && settings.peer_column_indices.empty(),
               "peer custody requires KZG and no other column source or selection");
        CustodyMask available;
        for (usize i = proof_count; i < advertised.size(); ++i) {
            ensure(advertised[i].any(), "empty peer custody assignment");
            available |= advertised[i];
        }
        ensure(available.count() >= follow_column_count, "insufficient custody coverage");
    }
    if (!settings.peer_column_indices.empty()) {
        ensure(settings.peer_column_indices.size() == 1 + settings.sync_peers.size(),
               "missing peer column selection");
        ensure(settings.require_columns && !settings.column_indices && !settings.column_source &&
                   settings.column_peers.empty(),
               "peer column selections require KZG and no other column source or selection");
        for (const auto &indices : settings.peer_column_indices)
            check_column_indices(indices);
        opts.column_indices = settings.peer_column_indices.front();
    }
    if (settings.column_indices) {
        ensure(settings.require_columns, "column indices require a KZG setup");
        check_column_indices(*settings.column_indices);
        opts.column_indices = *settings.column_indices;
    }
    opts.source = "reqresp"; // Recheck a resumed bid and delay fork choice until a verified child.
    opts.quiet = true;
    opts.max_gap = settings.max_gap;
    opts.output = settings.output;
    opts.exclusive_output = settings.attested_head;
    opts.archive_dir = settings.archive_dir;
    opts.update_forkchoice = bool(settings.notify);
    auto anchor_spec = spec;
    auto anchor_root = trusted_state;
    if (!settings.post_block_state.empty()) {
        opts.resume_after = state.slot;
        anchor_root = restore_post_block(anchor_spec, state, trusted_state, settings.post_block_state,
                                         settings.max_gap);
    }
    Chain chain(anchor_spec, state, opts);
    ensure(chain.root == anchor_root, "range trusted state root mismatch");
    chain.execute = settings.execute;
    chain.notify = settings.notify;
    ensure(!settings.require_columns ||
               (anchor_spec.has(Fork::Fulu) && anchor_spec.number_of_columns == follow_column_limit),
           "column retrieval needs a Fulu or later checkpoint with 128 columns");

    usize calls = 0, peak = 0, buffered = 0, verified_columns = 0, column_requests = 0;
    usize fallbacks = 0, rejected = 0;
    usize head_requests = 0, head_fallbacks = 0, rejected_heads = 0;
    usize envelope_requests = 0, envelope_fallbacks = 0, rejected_envelopes = 0;
    usize range_requests = 0, range_fallbacks = 0, rejected_ranges = 0;
    usize status_requests = 0, selected_peer = 0;
    std::vector<RangeSyncResult::Contribution> contributions;
    if (settings.retry_ranges)
        contributions.resize(1 + settings.sync_peers.size());
    const RangeExchange *primary = &exchange;
    auto candidate_peer = [&](usize i) -> const RangeExchange & {
        return i ? settings.sync_peers.at(i - 1) : exchange;
    };
    std::vector<std::vector<usize>> reserves;
    usize used = 0;
    std::function<void(usize)> prepare_reserve;
    auto replace_source = [&](usize failed) {
        if (used == reserves.size() && prepare_reserve)
            prepare_reserve(failed);
        if (used == reserves.size())
            return false;
        auto &group = reserves[used++];
        selected_peer = group.front();
        primary = &candidate_peer(selected_peer);
        if (!advertised.empty())
            custodians = std::move(group);
        return true;
    };
    auto request = [&](rpc::Request q, auto consume, const RangeExchange *source = nullptr,
                       usize *remaining = nullptr, bool *proof_unavailable = nullptr) {
        auto bytes = q.write(network);
        rpc::Response response(network, state.genesis_validators_root, q);
        ++calls;
        const auto &peer = source ? *source : *primary;
        bool complete = true;
        peer(q.method, bytes, [&](View packet) {
            ensure(complete, "range exchange suppressed a response failure");
            complete = false;
            auto max = network.max_payload_size;
            ensure(packet.size() <= max + max / 6 + 64, "oversize response frame");
            // Replay and the ancestry spool consume the original checked
            // SSZ. Status and column handlers need only the decoded object.
            constexpr bool keep = std::is_invocable_v<decltype(consume), rpc::Chunk &, Buffer>;
            Buffer raw;
            auto reply = response.read(packet, {.remaining = remaining, .ssz = keep ? &raw : nullptr});
            if (remaining)
                peak = std::max(peak, settings.max_buffered_bytes - *remaining);
            ensure(packet.empty(), "trailing range response bytes");
            if (auto error = std::get_if<rpc::Error>(&reply)) {
                // Only a dedicated proof request permits ResourceUnavailable.
                // Keep reading to EOF so a reset or trailing bytes still fail.
                if (proof_unavailable && q.method == LightFinality && error->code == 3) {
                    *proof_unavailable = true;
                    complete = true;
                    return;
                }
                throw Invalid("range peer returned error " + std::to_string(error->code));
            }
            if constexpr (keep)
                consume(reply, std::move(raw));
            else
                consume(reply);
            complete = true;
        });
        ensure(complete, "range exchange suppressed a response failure");
        response.finish();
    };
    ColumnWindow window;
    std::span<const Block> unapplied;
    if (settings.require_columns) {
        // Chain invokes this after checking the signed Fulu block or Gloas+
        // envelope, outside any active exchange. A clean stream can provide a
        // subset, but an interrupted stream cannot contribute even its prefix.
        chain.check_columns = [&](const Spec &s, const Root &root, u64 slot,
                                  std::span<const Pubkey> keys, const SignedBeaconBlockHeader *fulu,
                                  const ColumnSink &save) {
            if (settings.column_range_slots) {
                usize provider = selected_peer;
                auto download = [&] {
                    auto room = settings.max_buffered_bytes - buffered;
                    const auto count = window.rows.back().slot - slot + 1;
                    CustodyMask assigned;
                    // A later custody stream can invalidate all earlier rows.
                    std::array<usize, 1 + RangeSyncOptions::max_deferred_peers> staged{};
                    // Partition the selection once for this window. Every
                    // provider owes the same indices at every blob slot.
                    for (usize i = 0; i < std::max<usize>(1, custodians.size()); ++i) {
                        rpc::ColumnRange batch{{slot, count}, {}};
                        for (auto index : opts.column_indices)
                            if (!assigned[index] &&
                                (custodians.empty() || advertised[custodians[i]][index])) {
                                assigned.set(index);
                                batch.columns.push_back(index);
                            }
                        if (batch.columns.empty())
                            continue;
                        provider = custodians.empty() ? selected_peer : custodians[i];
                        const auto *source = &candidate_peer(provider);
                        auto needed = batch.columns.size() * window.rows.size();
                        staged.at(provider) = needed;
                        auto collect = [&](rpc::Chunk &reply) {
                            ensure(needed, "excess column range response");
                            window.add(s, std::get<DataColumnSidecar>(reply));
                            --needed;
                        };
                        ++column_requests;
                        request({ColumnsByRange, std::move(batch)}, collect, source, &room);
                        ensure(!needed, "incomplete column response");
                    }
                    for (usize i = 0; i < contributions.size(); ++i)
                        contributions[i].columns += staged[i];
                };
                while (window.rows.empty()) {
                    window.plan(s, unapplied, settings.column_range_slots,
                                settings.max_buffered_bytes - buffered);
                    try {
                        download();
                    } catch (const Invalid &failure) {
                        if (settings.rejected_peer)
                            settings.rejected_peer(provider, ColumnsByRange, slot,
                                                   window.rows.back().slot - slot + 1, failure.what());
                        // Drop all rows, even complete responses from other
                        // members of the old custody group. Charge a fresh
                        // budget only after releasing the previous window.
                        window = {};
                        if (!replace_source(provider))
                            throw;
                        ++rejected;
                        ++fallbacks;
                    }
                }
                // Once committed to a complete response, block binding, KZG
                // and local storage errors are fatal. Never switch here.
                window.consume(s, root, slot, keys, fulu, opts.column_indices,
                               *settings.require_columns, save);
                verified_columns += follow_column_count;
                return;
            }
            const auto width = fulu ? fulu_column_sidecar_width(s, root, slot, keys.size())
                                    : column_sidecar_width(s, root, slot, keys);
            auto room = settings.max_buffered_bytes - buffered;
            const auto capacity = settings.column_source
                                      ? std::min<usize>(room, 64u << 20) / (width + 4)
                                      : room / width;
            ensure(capacity, "column exceeds range sync buffer limit");
            constexpr usize needed = follow_column_count;
            ensure(!settings.recover_columns || capacity >= needed,
                   "column recovery requires room for the full selection");
            for (usize start = 0; start < needed;) {
                auto count = std::min(needed - start, capacity);
                const auto requested = std::span(opts.column_indices).subspan(start, count);
                if (settings.column_source) {
                    ++column_requests;
                    const auto limit = count * (width + 4);
                    auto raw = settings.column_source(root, requested, limit);
                    ensure(!raw.empty(), "required data columns unavailable");
                    ensure(raw.size() <= limit, "oversized column subset response");
                    peak = std::max(peak, buffered + raw.size());
                    auto parity = [&](const Root &block, std::span<const u64> spare, usize bytes) {
                        // The two simultaneous SSZ responses together must fit
                        // in the original request's buffer reservation.
                        ensure(bytes <= limit - raw.size(), "oversized parity request");
                        ++column_requests;
                        auto extra = settings.column_source(block, spare, bytes);
                        ensure(extra.size() <= bytes, "oversized column subset response");
                        peak = std::max(peak, buffered + raw.size() + extra.size());
                        return extra;
                    };
                    const auto &kzg = *settings.require_columns;
                    auto batch = settings.recover_columns
                                     ? complete_columns(s, root, slot, keys, fulu, opts.column_indices,
                                                        raw, kzg, parity)
                                     : verify_column_subset(s, root, slot, keys, requested, raw, kzg,
                                                            fulu);
                    if (save)
                        save(batch.items());
                    verified_columns += count;
                    start += count;
                    continue;
                }
                CustodyMask missing;
                for (auto index : requested)
                    missing[index] = true;
                std::vector<DataColumnSidecar> columns;
                columns.reserve(count);
                for (usize peer = 0; columns.size() < count; ++peer) {
                    const auto providers = custodians.empty() ? 1 + settings.column_peers.size()
                                                              : custodians.size();
                    if (peer == providers && (!extend_custody || !extend_custody(missing)))
                        break;
                    DataColumnsByRootIdentifier id;
                    id.block_root = root;
                    for (auto index : requested)
                        if (missing[index] &&
                            (custodians.empty() || advertised[custodians[peer]][index]))
                            id.columns.push_back(index);
                    if (id.columns.empty())
                        continue;
                    auto source = custodians.empty() ? (peer ? &settings.column_peers[peer - 1] : primary)
                                                      : &candidate_peer(custodians[peer]);
                    const auto before = columns.size();
                    ++column_requests;
                    if ((peer && custodians.empty()) || (extend_custody && peer >= initial_custodians))
                        ++fallbacks;
                    try {
                        // The response reader checks membership and uniqueness against
                        // this request. Commit its indices only after EOF and KZG.
                        std::array<u64, needed> indices{};
                        // Bound SSZ before decoding even when a replacement
                        // peer sends more data than the expected sidecar size.
                        auto room = settings.max_buffered_bytes - buffered - before * width;
                        auto collect = [&](rpc::Chunk &reply) {
                            auto &c = std::get<DataColumnSidecar>(reply);
                            // Req/Resp already bound the root to the request.
                            // Fulu carries the slot inside its signed header.
                            auto actual = fulu ? c.signed_block_header.message.slot : c.slot;
                            ensure(actual == slot && c.index < missing.size() && missing[c.index] &&
                                       columns.size() < count && column_dimensions(s, c, keys.size()),
                                   "invalid range column response");
                            indices[columns.size() - before] = c.index;
                            columns.push_back(std::move(c));
                        };
                        for (;;) {
                            try {
                                request({ColumnsByRoot, rpc::Columns{id}}, collect, source, &room);
                                break;
                            } catch (const RangeDisconnected &failure) {
                                // Native sessions cannot be reused after a reset.
                                // Only replace a sole provider before any bytes
                                // arrived. Never stitch together a broken reply.
                                if (!settings.retry_columns || custodians.size() != 1 ||
                                    columns.size() != before || before)
                                    throw;
                                if (settings.rejected_peer)
                                    settings.rejected_peer(selected_peer, ColumnsByRoot, slot, 1,
                                                           failure.what());
                                if (!replace_source(selected_peer))
                                    throw;
                                source = primary;
                                ++column_requests;
                                ++fallbacks;
                                ++rejected;
                            }
                        }
                        const auto fresh = std::span(columns).subspan(before);
                        if (providers == 1 && !extend_custody)
                            ensure(fresh.size() == id.columns.size(), "incomplete column response");
                        if (fresh.empty())
                            continue;
                        verify_column_subset(s, root, slot, keys, std::span(indices).first(fresh.size()),
                                             fresh, *settings.require_columns, fulu);
                        for (const auto &column : fresh)
                            missing[column.index] = false;
                    } catch (const Invalid &) {
                        if (settings.column_peers.empty())
                            throw;
                        columns.resize(before);
                        ++rejected;
                    }
                }
                ensure(columns.size() == count && missing.none(),
                       "incomplete column response");
                // Publication and storage failures are local, never peer failures.
                if (save)
                    save(columns);
                verified_columns += count;
                start += count;
            }
        };
    }

    struct Claim {
        wire::Status status;
        std::optional<u64> checkpoint_slot;
    };
    // Keep all accepted claims, including column-only providers. A second
    // provider may not override another peer's deferred checkpoint.
    std::vector<Claim> claims;
    std::array<std::optional<wire::Status>, RangeSyncOptions::max_deferred_peers + 1> accepted{};
    std::array<bool, RangeSyncOptions::max_deferred_peers + 1> attempted{};
    u64 earliest = 0;
    std::optional<ProvenFinality> proof;
    std::optional<RangeTarget> attested;
    std::optional<usize> finality_peer;
    u64 observed = now;
    auto clock = [&] {
        auto current = settings.slot_clock ? settings.slot_clock() : now;
        ensure(current >= observed, "range Status clock moved backwards");
        observed = current;
        return current;
    };
    auto select_finality = [&](ProvenFinality cert, u64 current) {
        const auto &header = cert.header;
        ensure((header.slot > state.slot || (settings.attested_head && header.slot == state.slot)) &&
                   header.slot < cert.signature_slot &&
                   cert.signature_slot <= current && header.state_root != Root{},
               "signed finality does not advance the checkpoint within the trusted clock");
        target = {header.slot, hash_tree_root(spec, header), header.state_root};
        proof = std::move(cert);
    };
    if (prove) {
        ensure(anchor_spec.has(Fork::Altair) && !anchor_spec.has(Fork::Izar) &&
                   anchor_spec.checks_signatures && state.slot == state.latest_block_header.slot &&
                   state.latest_block_header.state_root == Root{} && now > state.slot,
               "signed finality requires a recent Altair through Heze post-block state");
        if (settings.read_finality) {
            auto cert = settings.read_finality(anchor_spec, state, anchor_root);
            select_finality(std::move(cert), clock());
        }
    }
    // A deferred dial can happen inside Chain::apply, before KZG or Engine
    // validation. Advertise only the original trusted checkpoint. Never
    // expose this private intermediate state as our head or history floor.
    const auto initial_slot = state.slot;
    const auto initial_head = chain.head;
    const auto initial_head_slot = state.latest_block_header.slot;
    const auto initial_finality = state.finalized_checkpoint;
    usize next_reserve = 0;
    enum class Search { Initial, Reserve, Joint };
    auto select_peer = [&](usize first, Search search = Search::Initial,
                           const CustodyMask *needed = nullptr) {
        const bool reserve_only = search != Search::Initial;
        const bool joint = search == Search::Joint;
        const auto &genesis = state.genesis_validators_root;
        const auto &cp = initial_finality;
        auto method = network.has(Fork::Fulu) ? StatusV2 : StatusV1;
        wire::Status local{fork_digest(network, epoch, genesis), cp.root, cp.epoch, initial_head,
                           initial_head_slot, {}};
        if (method == StatusV2)
            local.earliest_available_slot = initial_slot + 1;
        auto validate = [&](const wire::Status &remote, bool proof_only) {
            std::optional<u64> pending;
            const auto received = clock();
            auto observed_epoch = received / spec.slots_per_epoch;
            ensure(spec.fork_at(observed_epoch) == network.fork &&
                       fork_digest(network, observed_epoch, genesis) == local.fork_digest,
                   "range Status fork changed during negotiation");
            auto incompatible = [&](const char *reason) {
                throw Invalid(std::string("range peer does not advertise selected target (") + reason +
                              ", head " + std::to_string(remote.head_slot) + ", clock " +
                              std::to_string(received) + ", target " + std::to_string(target.slot) +
                              ", finalized epoch " + std::to_string(remote.finalized_epoch) +
                              ", earliest " + (remote.earliest_available_slot
                                  ? std::to_string(*remote.earliest_available_slot) : "unknown") + ")");
            };
            if (remote.head_slot > received)
                incompatible("future head");
            std::optional<Root> known;
            if (remote.finalized_epoch == cp.epoch)
                known = cp.root;
            else if (!remote.finalized_epoch)
                known = Root{};
            else if (remote.head_slot > target.slot &&
                     remote.finalized_epoch <= target.slot / spec.slots_per_epoch) {
                // A later peer can have finalized a checkpoint that was
                // not yet final at the target. Check its root if available.
                const auto slot = chain.step.start_of(remote.finalized_epoch);
                if (slot == target.slot)
                    known = target.block;
                else if (slot == state.slot)
                    known = chain.head;
                else if (slot > state.slot)
                    pending = slot;
                else if (state.slot - slot <= spec.slots_per_historical_root)
                    known = chain.step.block_root_at(slot);
                else if (reserve_only && (slot >= initial_slot ||
                                          initial_slot - slot <= spec.slots_per_historical_root))
                    incompatible("checkpoint no longer retained");
            }
            rpc::check_peer(network, genesis, observed_epoch, remote, known);
            if (remote.finalized_epoch < cp.epoch ||
                remote.finalized_epoch > remote.head_slot / spec.slots_per_epoch)
                incompatible("finalized epoch outside range");
            // The peer's Status can establish compatibility, never the
            // target. Recheck all target-dependent claims after proof.
            if (native_proof && !proof) {
                if (remote.head_slot <= state.slot || remote.head_root == Root{})
                    incompatible("no newer head");
                return pending;
            }
            const bool same_tip = remote.head_slot == target.slot && remote.head_root == target.block;
            const bool later_tip = remote.head_slot > target.slot && remote.head_root != Root{} &&
                                   remote.head_root != target.block;
            if (!same_tip && !later_tip)
                incompatible("wrong head");
            if (!proof_only && remote.earliest_available_slot &&
                *remote.earliest_available_slot > target.slot)
                incompatible("history pruned");
            for (const auto &claim : claims)
                if (claim.status.finalized_epoch == remote.finalized_epoch &&
                    claim.status.finalized_root != remote.finalized_root)
                    incompatible("conflicting peer finality");
            return pending;
        };
        // Commit no history floor or deferred finality claim before clean
        // EOF. Even a valid first Status may be followed by a stream error.
        if (!reserve_only) {
            custodians.clear();
            selection.reset();
        }
        CustodyMask covered;
        CustodyMask outstanding;
        std::vector<usize> group;
        if (joint) {
            // Never redial a retired provider or promote an unused proof
            // peer. Avoid opening streams for an impossible replacement.
            for (auto c : opts.column_indices)
                outstanding.set(c);
            // A failed stream invalidates the entire window, but the other
            // live sessions can still serve a fresh, disjoint partition.
            // Prefer the current group. A whole standby can temporarily
            // displace healthy partials, so also consider earlier sessions.
            auto retain = [&](usize i) {
                if (!accepted[i] || (advertised[i] & outstanding).none() ||
                    accepted[i]->earliest_available_slot.value_or(0) > initial_slot + 1)
                    return;
                group.push_back(i);
                outstanding &= ~advertised[i];
            };
            for (auto i : custodians)
                retain(i);
            for (usize i = first; i < advertised.size() && outstanding.any(); ++i)
                retain(i);
            if (outstanding.none()) {
                reserves.push_back(std::move(group));
                return;
            }
            CustodyMask available;
            for (usize i = first; i < advertised.size(); ++i)
                if (!attempted[i])
                    available |= advertised[i];
            if ((outstanding & ~available).any())
                return;
        }
        bool ready = reserve_only;
        bool only_unavailable = true;
        for (usize i = first; i <= settings.sync_peers.size(); ++i) {
            const auto &peer = candidate_peer(i);
            const bool proof_only = i < proof_count;
            // A verified proof fixes the target. Skip unused proof services
            // without a dial, even if they advertise enough custody.
            if (proof_only && proof)
                continue;
            ensure(!proof_count || proof_only || proof, "split finality proof unavailable");
            const bool last_candidate = proof_only ? i + 1 == proof_count
                                                   : i == settings.sync_peers.size();
            if (needed) {
                if (attempted[i] || (advertised[i] & *needed).none())
                    continue;
            } else if (joint) {
                if (attempted[i] || (advertised[i] & outstanding).none())
                    continue;
            } else if (ready) {
                // Prefer a single provider that covers every selected index.
                if (!advertised.empty() &&
                    !std::ranges::all_of(opts.column_indices, [&](u64 c) { return advertised[i][c]; }))
                    continue;
                if (!settings.peer_column_indices.empty() &&
                    settings.peer_column_indices[i] != opts.column_indices)
                    continue;
            } else if (!custodians.empty() && (advertised[i] & ~covered).none())
                continue;
            wire::Status candidate{};
            std::optional<u64> pending;
            bool received_status = false;
            const bool reused = attempted[i];
            if (reused && !accepted[i])
                continue;
            try {
                // A first-stream handoff may promote a column provider.
                // Revalidate the original Status without opening a second stream.
                if (reused) {
                    candidate = *accepted[i];
                    pending = validate(candidate, proof_only);
                } else {
                    attempted[i] = true;
                    ++status_requests;
                    request(
                        {method, local},
                        [&](const rpc::Chunk &chunk) {
                            received_status = true;
                            candidate = std::get<wire::Status>(chunk);
                            pending = validate(candidate, proof_only);
                        },
                        &peer);
                }
                // Initial providers must cover the same interval as a
                // standby. Otherwise cursor advancement can hide the first
                // parent from every later retry, even on a complete peer.
                if ((settings.retry_ranges || (reserve_only && !needed)) && !proof_only &&
                    candidate.earliest_available_slot.value_or(0) > initial_slot + 1)
                    throw Invalid(ready ? "reserve history pruned" : "provider history pruned");
            } catch (const Invalid &failure) {
                if (settings.rejected_peer)
                    settings.rejected_peer(i, method, 0, 0, failure.what());
                if (proof_only) {
                    only_unavailable &= !received_status &&
                        (dynamic_cast<const RangeConnectUnavailable *>(&failure) ||
                         dynamic_cast<const RangeGreetingClosed *>(&failure) ||
                         dynamic_cast<const RangeDisconnected *>(&failure) ||
                         dynamic_cast<const rpc::multistream::Unsupported *>(&failure));
                    if (last_candidate && only_unavailable)
                        throw ProofPeersExhausted(failure.what());
                }
                if (!ready && last_candidate)
                    throw;
                continue;
            }
            if (ready) {
                claims.push_back({candidate, pending});
                if (needed) {
                    // Keep the block provider and original KZG selection.
                    // The new session supplies only missing by-root columns.
                    custodians.push_back(i);
                    return;
                }
                if (joint) {
                    accepted[i] = candidate;
                    group.push_back(i);
                    outstanding &= ~advertised[i];
                    if (outstanding.any())
                        continue;
                    reserves.push_back(std::move(group));
                    return;
                }
                reserves.push_back({i});
                if (reserve_only) {
                    next_reserve = i + 1;
                    return;
                }
                continue;
            }
            if (custodians.empty())
                primary = &peer;
            if (native_proof && !proof) {
                // A peer can explicitly decline this optional protocol
                // before the request is sent. No proof bytes, Status claims
                // or custody from that unselected peer enter the replay.
                std::optional<LightClientFinalityUpdate> reply;
                bool unavailable = false;
                try {
                    request({LightFinality}, [&](rpc::Chunk &chunk) {
                        ensure(!reply, "multiple range finality updates");
                        reply.emplace(std::get<LightClientFinalityUpdate>(std::move(chunk)));
                    }, nullptr, nullptr, proof_only ? &unavailable : nullptr);
                } catch (const rpc::multistream::Unsupported &failure) {
                    if (settings.rejected_peer)
                        settings.rejected_peer(i, LightFinality, 0, 0, failure.what());
                    if (!reply && proof_only && last_candidate && only_unavailable)
                        throw ProofPeersExhausted(failure.what());
                    if (reply || last_candidate)
                        throw;
                    continue;
                } catch (const RangeDisconnected &failure) {
                    // A dedicated proof service may reset its stream after
                    // Status but before sending the first response byte.
                    // Never promote a data peer or reuse this session.
                    if (reply || !proof_only)
                        throw;
                    if (settings.rejected_peer)
                        settings.rejected_peer(i, LightFinality, 0, 0, failure.what());
                    if (last_candidate && only_unavailable)
                        throw ProofPeersExhausted(failure.what());
                    if (last_candidate)
                        throw;
                    continue;
                }
                if (unavailable) {
                    ensure(!reply, "unexpected finality error after update");
                    constexpr auto reason = "range peer returned error 3 (ResourceUnavailable)";
                    if (settings.rejected_peer)
                        settings.rejected_peer(i, LightFinality, 0, 0, reason);
                    if (last_candidate && only_unavailable)
                        throw ProofPeersExhausted(reason);
                    ensure(!last_candidate, reason);
                    continue;
                }
                ensure(reply.has_value(), "missing range finality update");
                auto schema = spec.fork_at(reply->attested_header.beacon.slot / spec.slots_per_epoch);
                auto update = expand_light_update(spec.at(schema), std::move(*reply));
                auto current = clock();
                auto final = verified_finality(anchor_spec, state, anchor_root, schema, update, current);
                select_finality({final.beacon, update.signature_slot,
                                 update.sync_aggregate.sync_committee_bits.count()}, current);
                if (settings.attested_head) {
                    // verified_finality authenticates both headers. Keep the
                    // finalized checkpoint separate from the signed tip.
                    const auto &tip = update.attested_header.beacon;
                    ensure(tip.slot > final.beacon.slot && tip.state_root != Root{},
                           "attested head must follow the finalized checkpoint");
                    if (settings.previous_attested_slot) {
                        ensure(final.beacon.slot > state.slot, "signed finality does not advance");
                        ensure(tip.slot > *settings.previous_attested_slot, "attested head does not advance");
                    }
                    target = {tip.slot, hash_tree_root(spec, tip), tip.state_root};
                    attested = target;
                }
                pending = validate(candidate, proof_only);
                // The proof, its target and the corresponding Status are all
                // verified before considering freshness. A lagging signed
                // head may yield to another dedicated service in this pool,
                // but it is not a transport failure that permits a new batch.
                if (settings.max_attested_lag && observed - target.slot > *settings.max_attested_lag) {
                    const auto reason = "attested head lag " + std::to_string(observed - target.slot) +
                                        " exceeds " + std::to_string(*settings.max_attested_lag) + " slots";
                    if (settings.rejected_peer)
                        settings.rejected_peer(i, LightFinality, 0, 0, reason);
                    if (!proof_only || last_candidate)
                        throw Invalid(reason);
                    only_unavailable = false;
                    proof.reset();
                    attested.reset();
                    target = {};
                    continue;
                }
                finality_peer = i;
            }
            if (!reused) {
                accepted[i] = candidate;
                claims.push_back({candidate, pending});
            }
            if (proof_only)
                continue;
            if (custodians.empty()) {
                selected_peer = i;
                earliest = candidate.earliest_available_slot.value_or(0);
            }
            if (!advertised.empty()) {
                custodians.push_back(i);
                covered |= advertised[i];
                selection = custody_selection(covered);
                if (!selection)
                    continue;
                if (settings.defer_reserves && custodians.size() == 1) {
                    // Preserve every standby that covers the default request.
                    // A peer advertising 64 or more columns can still miss a
                    // selected index. Count its other columns as backups.
                    CustodyMask original, eligible = covered;
                    // depth[n] covers columns advertised by at least n
                    // other reserves. Update backwards to count each
                    // identity only once, without opening a connection.
                    std::array<CustodyMask, 1 + RangeSyncOptions::max_deferred_peers> depth{};
                    depth[0] = covered;
                    usize others = 0;
                    for (auto index : *selection)
                        original.set(index);
                    for (usize j = i + 1; j < advertised.size(); ++j) {
                        if (attempted[j])
                            continue;
                        const auto &mask = advertised[j];
                        if ((original & ~mask).none()) {
                            eligible &= mask;
                            continue;
                        }
                        for (usize n = ++others; n; --n)
                            depth[n] |= depth[n - 1] & mask;
                    }
                    // Maximize the minimum backup count over the fixed
                    // selection. Ties retain ascending column order.
                    for (usize n = others; n; --n)
                        if (auto recoverable = custody_selection(eligible & depth[n])) {
                            selection = recoverable;
                            break;
                        }
                }
                opts.column_indices = *selection;
                initial_custodians = custodians.size();
            }
            if (!settings.peer_column_indices.empty())
                opts.column_indices = settings.peer_column_indices[i];
            if (!settings.retry_ranges)
                return;
            if (settings.defer_reserves) {
                next_reserve = i + 1;
                return;
            }
            ready = true;
        }
        ensure(ready, "insufficient custody coverage after Status");
        next_reserve = settings.sync_peers.size() + 1;
    };
    if (settings.check_status || settings.current_slot || settings.slot_clock ||
        !settings.sync_peers.empty() || !advertised.empty())
        select_peer(0);
    if (settings.defer_reserves)
        prepare_reserve = [&](usize failed) {
            // Retire only this session, even if a whole standby takes
            // over. Keep its original claim and never dial the ID again.
            accepted[failed].reset();
            select_peer(next_reserve, Search::Reserve);
            // Initial selection can skip an undialed custodian whose
            // columns were redundant until the failed peer disconnected.
            // The joint search excludes every previously attempted ID.
            if (used == reserves.size() && !advertised.empty())
                select_peer(proof_count, Search::Joint);
        };
    if (settings.retry_columns) {
        prepare_reserve = [&](usize failed) {
            // A replacement must also serve later blocks and envelopes.
            // Search::Reserve requires the entire original custody selection.
            select_peer(failed + 1, Search::Reserve);
        };
        extend_custody = [&](const CustodyMask &missing) {
            const auto before = custodians.size();
            select_peer(selected_peer + 1, Search::Reserve, &missing);
            return custodians.size() > before;
        };
    }
    std::optional<CheckpointFile> restart;
    auto stage_restart = [&] {
        if (settings.finalized_output.empty() || !proof || state.slot != proof->header.slot)
            return;
        ensure(chain.head == hash_tree_root(spec, proof->header) && chain.root == proof->header.state_root,
               "finalized restart checkpoint mismatch");
        // The signed header may precede a missed epoch boundary or a fork.
        // Write its exact post-state before the next transition mutates it.
        restart.emplace(settings.finalized_output, chain.step.s, state);
    };
    stage_restart();
    if (settings.signers)
        chain.step.shared.swap_signers(*settings.signers);
    const auto target_spec = spec.at(spec.fork_at(target.slot / spec.slots_per_epoch));
    ensure(!settings.column_range_slots ||
               (anchor_spec.fork == Fork::Fulu && target_spec.fork == Fork::Fulu),
           "--column-range-slots requires a Fulu range");
    BlockSpool history;
    std::vector<Hint> hints;
    if (settings.by_head) {
        const auto batch = std::min(settings.slots_per_request, network.max_request_blocks_deneb);
        ensure(batch && target.block != chain.head, "invalid ancestry target");
        Root next = target.block;
        u64 child = target.slot;
        auto commit = [&](u64 slot, const Root &post, const Hint &hint, View raw) {
            // The count is in blocks. Across missed slots a reply may
            // include the known anchor and older wire-checked ancestors.
            if (next == chain.head) {
                ensure(slot <= state.latest_block_header.slot, "invalid anchor overlap");
                return;
            }
            ensure(slot > std::max(state.slot, opts.resume_after) &&
                       (history.empty() ? slot == target.slot : slot < child),
                   "disconnected head response");
            ensure(child - slot <= settings.max_gap, "range gap exceeds limit");
            if (history.empty())
                ensure(post == target.state, "range target mismatch");
            ensure(raw.size() <= settings.max_buffered_bytes, "range sync buffer limit exceeded");
            history.push(next, slot, raw);
            hints.push_back(hint);
            child = slot;
            next = hint.parent;
        };
        struct Candidate {
            u64 slot;
            Root post;
            Hint hint;
            Buffer bytes;
        };
        const auto providers = settings.head_peers.size() + 1;
        usize first = 0;
        u64 left = batch;
        while (next != chain.head) {
            const auto before = history.size();
            const auto count = std::min(left, child - state.slot);
            const rpc::Request q{BlocksByHead, rpc::Head{next, count}};
            for (usize attempt = 0; attempt < providers; ++attempt) {
                const auto peer = (first + attempt) % providers;
                ++head_requests;
                head_fallbacks += peer != 0;
                std::vector<Candidate> fresh;
                auto remaining = settings.max_buffered_bytes;
                auto receive = [&](const rpc::Chunk &reply, Buffer raw) {
                    const auto &b = std::get<SignedBeaconBlock>(reply).message;
                    if (providers == 1)
                        commit(b.slot, b.state_root, Hint(b), raw);
                    else
                        fresh.push_back({b.slot, b.state_root, Hint(b), std::move(raw)});
                };
                // Without retries any failure discards the entire private
                // spool. Keep streaming directly to disk in that case.
                if (providers == 1) {
                    request(q, receive);
                    break;
                }
                try {
                    request(q, receive, peer ? &settings.head_peers[peer - 1] : nullptr, &remaining);
                } catch (const Invalid &) {
                    ++rejected_heads;
                    continue;
                }
                if (fresh.empty())
                    continue;
                // Only clean EOF commits a prefix. The codec checked the
                // requested root, fork context and every descending link.
                // Local limits, target checks and spool failures are fatal.
                for (const auto &b : fresh)
                    commit(b.slot, b.post, b.hint, b.bytes);
                left = fresh.size() < count ? count - fresh.size() : batch;
                first = fresh.size() < count ? (peer + 1) % providers : 0;
                break;
            }
            ensure(before != history.size(), "required head ancestor unavailable");
        }
        ensure(child - state.slot <= settings.max_gap, "range gap exceeds limit");
    }
    u64 cursor = std::max(state.slot, opts.resume_after);
    // A peer may reject a range entirely below its advertised history.
    // Keep the trusted state fixed so the gap and first parent still check.
    const auto range_providers = settings.range_peers.size() + 1;
    if (!settings.by_head && range_providers == 1 && earliest > cursor)
        cursor = earliest - 1;
    usize first_provider = 0;
    u64 range_end = cursor;
    while (cursor < target.slot) {
        // Empty replies only advance the search cursor. A subsequent parent
        // link and the trusted target must still account for all missed slots.
        auto gap = cursor - state.slot;
        ensure(gap < settings.max_gap, "range gap exceeds limit");
        auto count =
            std::min({limit, settings.slots_per_request, settings.max_gap - gap, target.slot - cursor});
        buffered = 0;
        auto account = [&](Buffer data) {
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
        auto append = [&](const Hint &hint, u64 slot, Buffer bytes) {
            ensure(!blocks.empty() || hint.parent == chain.head, "disconnected range response");
            if (outstanding && hint.parent_hash == parent_bid)
                needs.push_back({parent_slot, hint.parent});
            parent_slot = slot;
            parent_bid = hint.bid;
            outstanding = network.fork_at(slot / network.slots_per_epoch) >= Fork::Gloas;
            blocks.push_back({slot, std::move(bytes), hint.blobs});
        };
        if (settings.by_head) {
            ensure(!history.empty(), "missing head response");
            while (!history.empty() && blocks.size() < settings.slots_per_request) {
                Buffer bytes;
                auto slot = history.pop(bytes).second;
                append(hints.back(), slot, account(std::move(bytes)));
                hints.pop_back();
            }
        } else {
            // Keep the original window end across clean short streams. A
            // secondary may have older blocks than the primary advertises.
            if (range_providers > 1) {
                if (cursor == range_end) {
                    first_provider = 0;
                    if (cursor + 1 < earliest)
                        count = std::min(count, earliest - cursor - 1);
                    range_end = cursor + count;
                } else {
                    count = std::min(count, range_end - cursor);
                }
            }
            rpc::Request q{BlocksByRange, wire::BlocksByRange{cursor + 1, count, 1}};
            bool empty = false;
            bool handoff = false;
            for (usize attempt = 0; attempt < range_providers; ++attempt) {
                const auto peer = (first_provider + attempt) % range_providers;
                if (!peer && cursor + 1 < earliest)
                    continue;
                ++range_requests;
                range_fallbacks += peer != 0;
                struct Candidate {
                    u64 slot;
                    Hint hint;
                    Buffer bytes;
                };
                std::vector<Candidate> fresh;
                bool valid_target = true;
                auto receive = [&](const rpc::Chunk &reply, Buffer raw) {
                    const auto &b = std::get<SignedBeaconBlock>(reply).message;
                    if (b.slot == target.slot)
                        valid_target = b.state_root == target.state &&
                                       hash_tree_root(target_spec, b) == target.block;
                    if (range_providers == 1 && !settings.retry_ranges) {
                        ensure(valid_target, "range target mismatch");
                        append(Hint(b), b.slot, account(std::move(raw)));
                    } else
                        fresh.push_back({b.slot, Hint(b), std::move(raw)});
                };
                if (settings.retry_ranges) {
                    // Stage the entire response before touching the parent
                    // cursor, replay or Engine. Empty intervals remain
                    // provisional until a child links to the checked branch.
                    for (;;) {
                        auto room = settings.max_buffered_bytes;
                        try {
                            request(q, receive, primary, &room);
                            ensure(!fresh.empty() || (count < target.slot - cursor &&
                                                      count < settings.max_gap - gap),
                                   "required range block unavailable");
                            // A clean suffix can omit the block that joins
                            // this window to our checked branch. Reject it
                            // before crediting the source or moving the cursor.
                            // A conflicting signed target remains fatal below.
                            if (valid_target && !fresh.empty())
                                ensure(fresh.front().hint.parent == chain.head,
                                       "disconnected range response");
                            break;
                        } catch (const Invalid &failure) {
                            if (settings.rejected_peer)
                                settings.rejected_peer(selected_peer, BlocksByRange, cursor + 1,
                                                       count, failure.what());
                            fresh.clear();
                            if (!replace_source(selected_peer))
                                throw;
                            // An empty page can hide a required parent. Do
                            // not carry its cursor over to a new provider.
                            // Preserve any independently verified skip at
                            // the checkpoint, and never replay applied data.
                            const auto checked = std::max(state.slot, opts.resume_after);
                            if (cursor > checked) {
                                cursor = checked;
                                gap = cursor - state.slot;
                                count = std::min({limit, settings.slots_per_request,
                                                  settings.max_gap - gap, target.slot - cursor});
                                q.params = wire::BlocksByRange{cursor + 1, count, 1};
                            }
                            valid_target = true;
                            ++range_requests;
                            ++range_fallbacks;
                            ++rejected_ranges;
                        }
                    }
                    ensure(valid_target, "range target mismatch");
                    contributions.at(selected_peer).blocks += fresh.size();
                    for (auto &b : fresh)
                        append(b.hint, b.slot, account(std::move(b.bytes)));
                    break;
                }
                if (range_providers == 1) {
                    // A peer may explicitly close the first block
                    // stream or return no blocks even for the proven target.
                    // Only the initial data provider can relinquish this role,
                    // before any response data, replay or Engine effect.
                    const bool eligible = proof && !settings.split_finality && range_requests == 1 &&
                                          selected_peer < settings.sync_peers.size();
                    try {
                        request(q, receive);
                        handoff = eligible && blocks.empty() && count == target.slot - cursor;
                    } catch (const RangeDisconnected &failure) {
                        if (!blocks.empty())
                            throw;
                        if (eligible) {
                            handoff = true;
                        } else {
                            // A pinned target may lose its only custodian
                            // immediately after Status. Retry the identical
                            // first request once, before any replay or
                            // execution. Keep the selected column indices.
                            if (proof || range_requests != 1 || !settings.retry_columns ||
                                custodians.size() != 1)
                                throw;
                            if (settings.rejected_peer)
                                settings.rejected_peer(selected_peer, BlocksByRange, cursor + 1,
                                                       count, failure.what());
                            if (!replace_source(selected_peer))
                                throw;
                            ++range_requests;
                            ++range_fallbacks;
                            ++rejected_ranges;
                            request(q, receive);
                        }
                    }
                    break;
                }
                auto room = settings.max_buffered_bytes;
                try {
                    request(q, receive, peer ? &settings.range_peers[peer - 1] : nullptr, &room);
                } catch (const Invalid &) {
                    ++rejected_ranges;
                    continue;
                }
                if (fresh.empty()) {
                    empty = true;
                    continue;
                }
                // Only a clean stream can contribute blocks. The checked
                // parent, trusted targets and signed transitions are fatal
                // on disagreement, outside the exchange retry.
                ensure(valid_target, "range target mismatch");
                for (auto &b : fresh)
                    append(b.hint, b.slot, account(std::move(b.bytes)));
                first_provider = (peer + 1) % range_providers;
                break;
            }
            if (handoff) {
                // Keep the signed target and first Status claim. A different
                // history floor must not skip anything on the new connection.
                select_peer(selected_peer + 1);
                cursor = earliest > state.slot ? earliest - 1 : state.slot;
                continue;
            }
            if (range_providers > 1 && blocks.empty())
                ensure(empty && range_end < target.slot, "required range block unavailable");
        }
        if (blocks.empty()) {
            cursor += count;
            continue;
        }
        // A peer may stop after an initial prefix. Restart just after its
        // last response rather than assuming the rest of the slots were empty.
        cursor = blocks.back().slot;
        const bool failover = !settings.envelope_peers.empty();
        auto fetch_envelopes = [&](rpc::Request q, usize peer = 0) {
            ++envelope_requests;
            envelope_fallbacks += peer != 0;
            std::vector<std::pair<Envelope *, Buffer>> fresh;
            auto receive = [&](const rpc::Chunk &reply, Buffer raw) {
                auto &payload = std::get<SignedExecutionPayloadEnvelope>(reply);
                auto slot = payload.message.payload.slot_number;
                auto it = std::ranges::lower_bound(needs, slot, {}, &Envelope::slot);
                ensure(it != needs.end() && it->slot == slot &&
                           it->root == payload.message.beacon_block_root && it->bytes.empty(),
                       "unexpected envelope in range response");
                // Req/Resp enforces unique slots for range and unique roots
                // for root requests. The destinations are stable until EOF.
                if (failover)
                    fresh.emplace_back(&*it, std::move(raw));
                else
                    it->bytes = account(std::move(raw));
            };
            if (!failover)
                return request(std::move(q), receive);
            // Limit each decoded chunk against both the queued SSZ and the
            // uncommitted bytes from this stream. A failed stream contributes
            // nothing. Chain checks all signatures and bids outside this retry.
            auto room = settings.max_buffered_bytes - buffered;
            try {
                request(std::move(q), receive, peer ? &settings.envelope_peers[peer - 1] : nullptr,
                        &room);
            } catch (const Invalid &) {
                ++rejected_envelopes;
                return;
            }
            for (auto &[need, raw] : fresh)
                need->bytes = account(std::move(raw));
        };
        // Canonical range replies can omit the terminal bid. Fetch it by
        // root, along with any parent envelopes omitted by a partial reply.
        if (!settings.by_head && !needs.empty() && needs.back().slot >= earliest &&
            needs.back().slot - needs.front().slot < network.max_request_payloads)
            fetch_envelopes({PayloadsByRange, rpc::Range{needs.front().slot,
                                                         needs.back().slot - needs.front().slot + 1}});
        if (cursor == target.slot && outstanding)
            needs.push_back({cursor, target.block});
        // Keep each failover batch fixed. Only its unresolved roots go to
        // the next provider, including after an out-of-order subset.
        for (usize first = 0; first < needs.size();) {
            rpc::Roots missing;
            usize end = first;
            while (end < needs.size() && missing.size() < network.max_request_payloads) {
                if (needs[end].bytes.empty())
                    missing.push_back(needs[end].root);
                ++end;
            }
            if (missing.empty())
                break;
            if (!failover) {
                // Preserve single-peer progress retries across short streams.
                const auto before = buffered;
                fetch_envelopes({PayloadsByRoot, std::move(missing)});
                ensure(buffered > before, "required range envelope unavailable");
                continue;
            }
            for (usize peer = 0; !missing.empty(); ++peer) {
                ensure(peer <= settings.envelope_peers.size(), "required range envelope unavailable");
                fetch_envelopes({PayloadsByRoot, std::move(missing)}, peer);
                missing.clear();
                for (usize i = first; i < end; ++i)
                    if (needs[i].bytes.empty())
                        missing.push_back(needs[i].root);
            }
            first = end;
        }

        usize next = 0;
        chain.fetch = [&](u64 slot, const Root &root) {
            ensure(next < needs.size() && needs[next].slot == slot && needs[next].root == root,
                   "missing checked range dependency");
            return std::move(needs[next++].bytes);
        };
        unapplied = blocks;
        for (auto &block : blocks) {
            // The last checked head at or before an epoch boundary is the
            // checkpoint root, even if the boundary slot was missed.
            for (auto &[status, boundary] : claims)
                if (boundary && *boundary < block.slot) {
                    ensure(chain.head == status.finalized_root,
                           "advertised finality disagrees with replay");
                    boundary.reset();
                }
            chain.apply(block.bytes, block.slot);
            stage_restart();
            unapplied = unapplied.subspan(1);
        }
        unapplied = {};
        ensure(window.rows.empty(), "unconsumed Fulu column range");
        if (cursor == target.slot)
            chain.finish();
        ensure(next == needs.size(), "unconsumed range envelope");
        chain.fetch = {};
    }
    ensure(state.slot == target.slot && chain.head == target.block && chain.root == target.state,
           "range target mismatch");
    if (attested) {
        const auto finalized = hash_tree_root(spec, proof->header);
        ensure(state.finalized_checkpoint.root == finalized &&
                   chain.step.block_root_at(proof->header.slot) == finalized,
               "attested replay disagrees with proven finality");
    }
    for (const auto &[status, boundary] : claims) {
        // Only the replay determines our finality and the Engine labels.
        // An advanced peer may report a newer checkpoint beyond this range.
        const auto &local = state.finalized_checkpoint;
        const bool same = status.finalized_epoch == local.epoch && status.finalized_root == local.root;
        const bool newer = status.head_slot > target.slot && status.finalized_epoch > local.epoch;
        ensure(!boundary && (same || newer), "advertised finality disagrees with replay");
    }
    if (settings.retry_ranges) {
        usize blocks = 0, columns = 0;
        for (const auto &peer : contributions) {
            blocks += peer.blocks;
            columns += peer.columns;
        }
        ensure(blocks == chain.blocks && columns == verified_columns, "range provider count mismatch");
    }
    ensure(settings.finalized_output.empty() || restart.has_value(), "missing finalized restart state");
    chain.persist();
    if (restart)
        restart->publish(true);
    if (settings.signers)
        chain.step.shared.swap_signers(*settings.signers);
    return {std::move(state),
            chain.blocks,
            chain.verified_envelopes,
            calls,
            peak,
            verified_columns,
            column_requests,
            fallbacks,
            rejected,
            head_requests,
            head_fallbacks,
            rejected_heads,
            envelope_requests,
            envelope_fallbacks,
            rejected_envelopes,
            range_requests,
            range_fallbacks,
            rejected_ranges,
            status_requests,
            selected_peer,
            std::move(proof),
            finality_peer,
            selection,
            std::move(custodians),
            std::move(contributions),
            attested};
}
} // namespace cl
