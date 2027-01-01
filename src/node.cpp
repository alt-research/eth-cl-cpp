// SPDX-License-Identifier: GPL-3.0-only
#include "cl/node.hpp"
#include "cl/execution.hpp"
#include "checkpoint_file.hpp"
#include <iostream>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include "archive_store.inc"

namespace cl {
u64 read_slot(View data, usize offset) {
    ensure(offset <= data.size() && data.size() - offset >= 8, "missing SSZ slot");
    u64 n;
    std::memcpy(&n, data.data() + offset, 8);
    return n;
}
namespace {
void check_checkpoint(const Spec &s, const BeaconState &state) {
    ensure(state.fork.current_version == s.version(s.fork),
           "checkpoint fork version differs from config");
    check_state(s, state);
}
struct FileFields {
    std::ifstream &input;
    usize length;
    Buffer scratch{};
    usize size() const { return length; }
    View take(usize n) {
        scratch.resize(n);
        if (n)
            ensure(bool(input.read(reinterpret_cast<char *>(scratch.data()), n)), "read failed");
        return scratch;
    }
    template <class T> void read(const Spec &s, usize, usize n, T &x) {
        if constexpr (std::is_same_v<T, Validators>)
            Codec<T>::read_registry(s, n, x, [this](usize bytes) { return take(bytes); });
        else
            Codec<T>::read(s, take(n), x);
    }
};
} // namespace
BeaconState load_state(Spec &s, View data) {
    s.fork = s.fork_at(read_slot(data, 40) / s.slots_per_epoch);
    auto state = decode<BeaconState>(s, data);
    check_checkpoint(s, state);
    return state;
}
BeaconState load_state_file(Spec &s, const fs::path &file) {
    if (file.extension() == ".ssz_snappy")
        return load_state(s, read_file(file));
    std::ifstream input(file, std::ios::binary | std::ios::ate);
    if (!input)
        throw std::runtime_error("cannot open " + file.string());
    const auto size = input.tellg();
    ensure(size >= 48 && size <= UINT32_MAX, "invalid checkpoint size");
    const auto length = static_cast<usize>(size);
    input.seekg(0);
    // The slot precedes the fork-specific fields. Read it from the same
    // descriptor and buffer as the rest of the fixed section.
    Buffer head(48);
    ensure(bool(input.read(reinterpret_cast<char *>(head.data()), 48)), "missing SSZ slot");
    s.fork = s.fork_at(read_slot(head, 40) / s.slots_per_epoch);
    BeaconState state{};
    const auto width = Codec<BeaconState>::layout(s, state).size;
    ensure(width >= head.size() && width <= length, "truncated SSZ container");
    head.resize(width);
    ensure(bool(input.read(reinterpret_cast<char *>(head.data() + 48), width - 48)), "read failed");
    Reader<FileFields> r{{}, s, head, {input, length}, 0, width, width};
    BeaconState::visit(s, state, r);
    r.flush(length);
    ensure(r.pos == width && input.peek() == EOF && !input.bad(), "wrong checkpoint size");
#ifdef CL_FIXTURE_AUDIT
    extern void record_fixture(const fs::path &);
    record_fixture(file);
#endif
    check_checkpoint(s, state);
    return state;
}
namespace {
// The regular SSZ writer emits the fixed section with empty offset slots.
// Fill those slots before streaming the body so writes stay sequential.
struct StateOffsets : Gaps {
    const Spec &s;
    Buffer &head;
    usize size, pos = 0;
    template <class T> usize bytes(const T &value) { return encode(s, value).size(); }
    template <class T, Shape S, bool Track>
    usize bytes(const Sequence<T, S, Track> &list) {
        bounds(S, s).check(list.size());
        const auto width = Codec<T>::fixed(s);
        if (width == dynamic)
            return encode(s, list).size();
        ensure(!width || list.size() <= UINT32_MAX / width, "checkpoint too large");
        return width * list.size();
    }
    template <class T> void operator()(const T &value, const char *) {
        const auto width = Codec<T>::fixed(s);
        if (width != dynamic) {
            pos += width;
            return;
        }
        const auto n = bytes(value);
        ensure(n <= UINT32_MAX - size, "checkpoint too large");
        offset_to(head, pos, size);
        pos += 4;
        size += n;
    }
};
struct StateWriter : Gaps {
    const Spec &s;
    int fd;
    usize written = 0;
    void emit(View bytes) {
        while (!bytes.empty()) {
            auto n = write(fd, bytes.data(), bytes.size());
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                throw std::runtime_error("checkpoint write failed");
            bytes = bytes.subspan(usize(n));
            written += usize(n);
        }
    }
    template <class T> void field(const T &value) { emit(encode(s, value)); }
    template <class T, Shape S, bool Track> void field(const Sequence<T, S, Track> &list) {
        // StateOffsets checked each dynamic list's bound. Basic integer
        // lists use their native little-endian representation in SSZ.
        if constexpr (std::is_same_v<T, u8> || std::is_same_v<T, u64>) {
            emit({reinterpret_cast<const u8 *>(list.data()), list.size() * sizeof(T)});
        } else {
            // Fixed-width records have no intervening offsets. Reuse one
            // scratch buffer for the entire registry, including Izar.
            const auto width = Codec<T>::fixed(s);
            constexpr usize batch = 4096;
            if (width == dynamic || list.size() <= batch)
                return emit(encode(s, list));
            Buffer chunk;
            // StateOffsets already bounded list.size() * width. Both
            // validator schemas visit only plain, fixed-width SSZ fields.
            // Keep the storage live across batches, writing neither native
            // padding nor the pointer to the optional Izar data.
            if constexpr (std::is_same_v<T, Validator>) {
                ensure(width && batch <= chunk.max_size() / width, "oversize validator batch");
                chunk.resize(batch * width);
                const auto &rows = list.items();
                for (usize i = 0; i < rows.size(); i += batch) {
                    const auto end = std::min(i + batch, rows.size());
                    auto *dest = chunk.data();
                    const auto *limit = dest + (end - i) * width;
                    auto put = [&]<class F>(const F &field, const char *) {
                        static_assert(std::is_base_of_v<Plain<F>, Codec<F>>);
                        ensure(usize(limit - dest) >= sizeof(F), "oversize validator field");
                        std::memcpy(dest, &field, sizeof(F));
                        dest += sizeof(F);
                    };
                    for (usize j = i; j < end; ++j)
                        Validator::visit(s, rows[j], put);
                    ensure(dest == limit, "wrong checkpoint validator size");
                    emit({chunk.data(), (end - i) * width});
                }
                return;
            }
            chunk.reserve(batch * width);
            for (usize i = 0; i < list.size(); i += batch) {
                chunk.clear();
                const auto end = std::min(i + batch, list.size());
                for (usize j = i; j < end; ++j)
                    Codec<T>::write(s, chunk, list[j]);
                ensure(chunk.size() == (end - i) * width, "wrong checkpoint record size");
                emit(chunk);
            }
        }
    }
    template <class T> void operator()(const T &value, const char *) {
        if (Codec<T>::fixed(s) == dynamic)
            field(value);
    }
};
} // namespace
CheckpointFile::CheckpointFile(const fs::path &dest, const Spec &s, const BeaconState &state)
    : path(dest), tmp(path.string() + ".tmp.XXXXXX") {
    Buffer head;
    head.reserve(Codec<BeaconState>::layout(s, state).size);
    Writer fixed{{}, s, head, 0, false};
    BeaconState::visit(s, state, fixed);
    ensure(head.size() <= UINT32_MAX, "checkpoint too large");
    StateOffsets shape{{}, s, head, head.size()};
    BeaconState::visit(s, state, shape);
    ensure(shape.pos == head.size(), "wrong checkpoint header size");
    int fd = mkstemp(tmp.data());
    if (fd < 0)
        throw std::runtime_error("cannot open temporary checkpoint");
    try {
        StateWriter writer{{}, s, fd};
        writer.emit(head);
        BeaconState::visit(s, state, writer);
        ensure(writer.written == shape.size, "wrong checkpoint size");
        if (fsync(fd) != 0)
            throw std::runtime_error("checkpoint sync failed");
        if (close(std::exchange(fd, -1)) != 0)
            throw std::runtime_error("checkpoint close failed");
    } catch (...) {
        if (fd >= 0)
            close(fd);
        unlink(tmp.c_str());
        throw;
    }
}
CheckpointFile::~CheckpointFile() {
    if (!tmp.empty())
        unlink(tmp.c_str());
}
void CheckpointFile::publish(bool exclusive) {
    ensure(!tmp.empty(), "checkpoint already published");
    if (exclusive) {
        // A competing writer may have created the destination during replay.
        ensure(link(tmp.c_str(), path.c_str()) == 0, "cannot create new checkpoint");
        ensure(unlink(tmp.c_str()) == 0, "cannot unlink temporary checkpoint");
    } else {
        fs::rename(tmp, path);
    }
    tmp.clear();
    // Publish the directory entry durably as well as the file contents.
    // A late I/O error must not remove the already visible checkpoint.
    auto parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
    int directory = open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ensure(directory >= 0, "cannot open checkpoint directory");
    int synced = fsync(directory);
    ensure(close(directory) == 0 && synced == 0, "checkpoint directory sync failed");
}
void save_state(const fs::path &path, const Spec &s, const BeaconState &state, bool exclusive) {
    CheckpointFile(path, s, state).publish(exclusive);
}
Root latest_root(const Spec &s, const BeaconState &state, const Root &root) {
    auto header = state.latest_block_header;
    if (header.state_root == Root{})
        header.state_root = root;
    return hash_tree_root(s, header);
}
// The trusted state's latest header commits to the post-block state root
// once an empty slot has passed. Check both that commitment and the full
// forward transition before using the parent state for envelope validation.
Root restore_post_block(Spec &s, BeaconState &state, const Root &trusted, const fs::path &file,
                        u64 max_gap) {
    ensure(hash_tree_root(s, state) == trusted, "trusted state root mismatch");
    const auto &header = state.latest_block_header;
    ensure(s.has(Fork::Gloas) && header.slot && state.slot > header.slot &&
               state.slot - header.slot <= max_gap &&
               state.latest_execution_payload_bid.block_hash != state.latest_block_hash,
           "expected a pending bid after missed slots");
    auto post_spec = s;
    auto post = load_state_file(post_spec, file);
    auto root = hash_tree_root(post_spec, post);
    ensure(post_spec.has(Fork::Gloas) && post.slot == header.slot &&
               post.slot == post.latest_block_header.slot &&
               post.slot == post.latest_execution_payload_bid.slot &&
               post.latest_block_header.state_root == Root{} && root == header.state_root &&
               latest_root(post_spec, post, root) == hash_tree_root(s, header),
           "wrong post-block state");
    auto copy = post;
    Shared cache;
    Step step(post_spec, copy, cache);
    step.process_slots(state.slot);
    ensure(step.state_root() == trusted, "post-block state does not reproduce checkpoint");
    s = post_spec;
    state = std::move(post);
    return root;
}
NewPayloadRequest verify_envelope(Step &step, const SignedExecutionPayloadEnvelope &signed_payload,
                                  const Root &head) {
    const auto &e = signed_payload.message;
    const auto &p = e.payload;
    const auto &st = step.state;
    const auto &bid = st.latest_execution_payload_bid;
    ensure(step.s.has(Fork::Gloas) && e.beacon_block_root == head, "envelope block root mismatch");
    ensure(e.builder_index == bid.builder_index && p.gas_limit == bid.gas_limit &&
               p.prev_randao == bid.prev_randao && p.block_hash == bid.block_hash,
           "payload disagrees with bid");
    ensure(p.slot_number == st.slot && p.parent_hash == st.latest_block_hash &&
               e.parent_beacon_block_root == st.latest_block_header.parent_root,
           "payload parent or slot mismatch");
    ensure(hash_tree_root(step.s, e.execution_requests) == bid.execution_requests_root,
           "execution requests disagree with bid");
    ensure(p.timestamp == step.time_at(st.slot) && p.withdrawals == st.payload_expected_withdrawals,
           "wrong timestamp or withdrawals");
    ensure(has_whole_transactions(p), "empty transaction");
    step.expect_envelope_signature(signed_payload);
    step.settle();
    NewPayloadRequest r;
    r.execution_payload = p;
    r.parent_beacon_block_root = e.parent_beacon_block_root;
    r.execution_requests = e.execution_requests;
    for (const auto &c : bid.blob_kzg_commitments)
        r.versioned_hashes.push_back(versioned_hash(c));
    return r;
}
Chain::~Chain() = default;
Chain::Chain(const Spec &s, BeaconState &st, const Options &o) : opts(o), step(s, st, cache) {
    ensure(s.checks_signatures, "chain requires signature verification");
    root = step.state_root();
    head = latest_root(s, st, root);
    if (!opts.archive_dir.empty())
        archive = std::make_unique<ArchiveStore>(opts.archive_dir, opts.output, st.slot, head, root);
    remember_checkpoint();
    // A post-block SSZ checkpoint records the bid, not whether this process
    // already checked its envelope. The synthetic upgrade bid and genesis
    // have no outstanding payload.
    if (opts.check_anchor_bid() && s.has(Fork::Gloas) && st.latest_block_header.slot &&
        st.latest_execution_payload_bid.block_hash != st.latest_block_hash) {
        ensure(st.latest_block_header.slot == st.slot && st.latest_execution_payload_bid.slot == st.slot,
               "pending bid after missed slots requires --post-block-state");
        envelope = Envelope::Deferred;
    }
    if (!opts.envelopes.empty())
        fetch = [&o](u64 slot, const Root &) {
            return read_file(o.envelopes / (std::to_string(slot) + ".ssz"));
        };
}
void Chain::remember_checkpoint() {
    if (!opts.update_forkchoice)
        return;
    const auto &st = step.state;
    // Before Gloas a checkpoint commits to its own payload. With ePBS it
    // commits to the parent's execution block, even following a skipped bid.
    auto hash = step.s.has(Fork::Gloas) ? st.latest_execution_payload_bid.parent_block_hash
                                        : st.latest_execution_payload_header.block_hash;
    checkpoints.emplace_back(head, hash);
    if (checkpoints.size() > step.s.slots_per_historical_root)
        checkpoints.pop_front();
    auto finalized = st.finalized_checkpoint.root;
    if (finalized == Root{})
        return;
    if (finalized == last_finalized)
        return;
    last_finalized = finalized;
    auto it = std::find_if(checkpoints.rbegin(), checkpoints.rend(),
                           [&](const auto &entry) { return entry.first == finalized; });
    if (it != checkpoints.rend()) {
        finalized_execution = it->second;
        checkpoints.erase(checkpoints.begin(), std::prev(it.base()));
    } else if (archive) {
        // A restart can put the newly finalized block before the anchor.
        // Only use a payload commitment bound to this exact checkpoint root.
        if (auto hash = archive->finalized_hash(step))
            finalized_execution = *hash;
    }
}
void Chain::validate_execution(const NewPayloadRequest &req) {
    const auto &p = req.execution_payload;
    ensure(execution_hash(step.s, req) == p.block_hash, "execution block hash mismatch");
    if (execute) {
        execute(step.s, req);
        if (opts.update_forkchoice && opts.check_anchor_bid() && step.s.has(Fork::Gloas)) {
            awaiting_child = {p.block_hash, p.timestamp};
        } else {
            execution_head = p.block_hash;
            execution_time = p.timestamp;
            pending_update = true;
        }
    }
    if (opts.trace_payloads)
        std::cout << "payload " << step.state.slot << " " << p.block_number << " " << hex(p.block_hash)
                  << " " << hex(p.parent_hash) << " " << hex(p.state_root) << " "
                  << p.transactions.size() << " " << p.gas_used << "\n";
}
void Chain::verify_columns(std::span<const Pubkey> keys, const SignedBeaconBlockHeader *fulu) {
    if (!check_columns || keys.empty())
        return;
    if (archive)
        archive->capture_columns(step.s, head, step.state.slot, keys, fulu, opts.column_indices,
                                 check_columns);
    else if (collecting && collecting->slot == step.state.slot) {
        auto &held = collecting->columns;
        check_columns(step.s, head, step.state.slot, keys, fulu,
                      [&](std::span<const DataColumnSidecar> batch) {
                          ensure(batch.size() <= opts.column_indices.size() - held.size(),
                                 "excess terminal columns");
                          held.insert(held.end(), batch.begin(), batch.end());
                      });
        ensure(held.size() == opts.column_indices.size(), "missing terminal columns");
    } else
        check_columns(step.s, head, step.state.slot, keys, fulu, {});
}
void Chain::check_parent_payload(const BeaconBlock *next) {
    const bool terminal = !next && collecting && collecting->slot == step.state.slot;
    if (envelope == Envelope::None || (!next && envelope == Envelope::Deferred && !terminal))
        return;
    const auto &bid = step.state.latest_execution_payload_bid;
    if (next && next->body.signed_execution_payload_bid.message.parent_block_hash != bid.block_hash) {
        if (archive)
            archive->resolve(step.state.slot, {});
        envelope = Envelope::None;
        return;
    }
    ensure(bool(fetch) || (!execute && !check_columns && opts.source.empty() && !archive),
           "missing Gloas payload source");
    if (fetch) {
        auto data = fetch(step.state.slot, head);
        // Only HTTP 404 at a terminal block may leave a bid undecided.
        // An included parent needs its signed envelope before we advance.
        if (data.empty() && !next && !opts.source.empty()) {
            if (envelope != Envelope::Deferred)
                std::cout << "pending_envelope " << step.state.slot << " " << hex(head) << std::endl;
            envelope = Envelope::Deferred;
            return;
        }
        ensure(!data.empty(), "required payload envelope unavailable");
        auto payload = decode<SignedExecutionPayloadEnvelope>(step.s, data);
        auto req = verify_envelope(step, payload, head);
        // Bind the sidecars to the authenticated parent bid, including when
        // resuming a deferred envelope from a trusted post-block checkpoint.
        verify_columns(bid.blob_kzg_commitments.items(), nullptr);
        validate_execution(req);
        if (archive)
            archive->resolve(step.state.slot, data);
        if (terminal)
            collecting->envelope = std::move(data);
        ++verified_envelopes;
    }
    envelope = Envelope::None;
}
void Chain::apply(View data, std::optional<u64> expected_slot) {
    ensure(usable, "discard failed replay session");
    usable = false;
    const auto offset = offset_at(data, 0);
    auto slot = read_slot(data, offset);
    ensure(slot > opts.resume_after, "block conflicts with trusted missed slots");
    ensure(!expected_slot || slot == *expected_slot, "unexpected slot from node");
    ensure(slot > step.state.slot && slot - step.state.slot <= opts.max_gap,
           "block slot out of replay range");
    auto spec = step.s.at(step.s.fork_at(slot / step.s.slots_per_epoch));
    ensure(offset == 4 + (spec.has(Fork::Izar) ? sizeof(PqSignature) : sizeof(Signature)),
           "noncanonical signed block offset");
    auto block = decode<SignedBeaconBlock>(spec, data);
    ensure(block.message.parent_root == head, "block does not extend checkpoint");
    ensure(spec.permits_attester_slashings(slot) || block.message.body.attester_slashings.empty(),
           "block contains disabled attester slashing");
    check_parent_payload(&block.message);
    step.payload_request.reset();
    step.apply(block);
    ensure(spec.fork == step.s.fork, "unexpected fork transition");
    if (awaiting_child) {
        if (step.state.latest_execution_payload_bid.parent_block_hash == awaiting_child->first) {
            execution_head = awaiting_child->first;
            execution_time = awaiting_child->second;
            pending_update = true;
        }
        awaiting_child.reset();
    }
    root = block.message.state_root;
    head = latest_root(step.s, step.state, root);
    // Stage the signed block before streaming its columns. No range can be
    // published unless verification and execution both complete successfully.
    if (archive)
        archive->append(slot, head, block.message.parent_root, root, data, step.s.has(Fork::Gloas),
                        bool(execute));
    if (check_columns && step.s.fork == Fork::Fulu) {
        // Step::apply verified this exact header and settled the proposer
        // signature. The state's header holds the authenticated body root
        // and leaves state_root zero until the next slot.
        SignedBeaconBlockHeader header{step.state.latest_block_header, block.signature};
        header.message.state_root = root;
        verify_columns(block.message.body.blob_kzg_commitments.items(), &header);
    }
    if (step.payload_request)
        validate_execution(*step.payload_request);
    envelope = step.s.has(Fork::Gloas) ? Envelope::Pending : Envelope::None;
    remember_checkpoint();
    ++blocks;
    usable = true;
    if (!opts.quiet)
        std::cout << slot << " " << hex(head) << " state " << hex(root) << "\n";
}
void Chain::finish() {
    ensure(usable, "discard failed replay session");
    usable = false;
    check_parent_payload(nullptr);
    usable = true;
}
void Chain::persist() {
    ensure(usable && envelope != Envelope::Pending, "unverified checkpoint");
    usable = false;
    if (archive)
        archive->prepare();
    if (opts.update_forkchoice && pending_update) {
        ensure(bool(notify) && execution_head != Root{}, "missing verified execution head");
        // Single-branch replay cannot infer fast confirmation from gossip.
        // Limit the safe label to locally established finality.
        notify(step.s, {execution_head, finalized_execution, finalized_execution, execution_time});
        pending_update = false;
        std::cout << "execution_head " << hex(execution_head) << " safe " << hex(finalized_execution)
                  << " finalized " << hex(finalized_execution) << "\n";
    }
    if (archive)
        archive->publish();
    if (!opts.output.empty())
        save_state(opts.output, step.s, step.state, opts.exclusive_output);
    usable = true;
}
} // namespace cl
