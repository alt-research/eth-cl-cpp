// SPDX-License-Identifier: GPL-3.0-only
// Verify an offline archive and optionally export its retained ranges.
#include "cl/archive_req.hpp"
#include "cl/column_subset.hpp"
#include "cl/hash.hpp"
#include "cl/node.hpp"
#include "cl/publish.hpp"
#include <charconv>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>

using namespace cl;
namespace {
constexpr usize max_ranges = 4096, max_slots = 131072;
constexpr u64 max_column_bytes = 64u << 20;
// Entry zero is the base selection. Later entries name verified range anchors.
using ColumnSchedule = std::map<u64, ColumnSelection>;
constexpr char usage[] =
    "archive-retention --config FILE --archive-dir DIR --state-root HASH "
    "--retain-state-root HASH --target-root HASH [--require-columns SETUP [--column-indices LIST] "
    "[--column-indices-from START_SLOT LIST]...] "
    "[--export-dir NEW_DIR] INITIAL.ssz RETAINED.ssz";

Root parse_root(std::string_view value) {
    auto bytes = unhex(value);
    ensure(bytes.size() == 32 && chunk(bytes) != Root{}, "expected a nonzero 32-byte root");
    return chunk(bytes);
}
u64 number(std::string_view text) {
    u64 n{};
    auto end = text.data() + text.size();
    auto result = std::from_chars(text.data(), end, n);
    ensure(result.ec == std::errc{} && result.ptr == end, "invalid archive slot");
    return n;
}

struct Stamp {
    u64 bytes;
    fs::file_time_type modified;
    bool operator==(const Stamp &) const = default;
};
Stamp inspect(const fs::path &path, u64 limit) {
    ensure(fs::is_regular_file(fs::symlink_status(path)) && path.extension() != ".ssz_snappy",
           "expected an uncompressed regular file");
    auto n = fs::file_size(path);
    ensure(n && n <= limit, "file outside retention size limits");
    return {n, fs::last_write_time(path)};
}
struct Segment {
    fs::path path;
    u64 anchor{}, first{}, last{}, bytes{};
    Stamp manifest{};
    Root manifest_digest{};
    std::map<u64, Stamp> blocks, envelopes, columns;
    bool operator==(const Segment &) const = default;
};
void directory(const fs::path &path) {
    ensure(fs::is_directory(fs::symlink_status(path)), "expected a real archive directory");
}
// ArchiveResponder verifies the referenced objects. Also reject unlisted
// files, alternate branches, staging trees and unsupported sidecar stores.
std::vector<Segment> inventory(const fs::path &dir, u64 start, u64 limit, bool columns) {
    directory(dir);
    for (const auto &entry : fs::directory_iterator(dir))
        ensure(entry.path().filename() == "ranges", "expected only ranges in offline archive");
    directory(dir / "ranges");
    std::vector<fs::path> paths;
    for (const auto &entry : fs::directory_iterator(dir / "ranges")) {
        ensure(paths.size() < max_ranges, "too many archive ranges");
        paths.push_back(entry.path());
    }
    ensure(!paths.empty(), "empty archive");
    std::sort(paths.begin(), paths.end());
    std::vector<Segment> parts;
    u64 anchor = start;
    for (const auto &path : paths) {
        directory(path);
        auto name = path.filename().string();
        ensure(name.size() == 108 && name[20] == '-' && name[41] == '-', "invalid range name");
        auto &part = parts.emplace_back();
        part.path = path;
        part.anchor = anchor;
        part.first = number(name.substr(0, 20));
        part.last = number(name.substr(21, 20));
        ensure(anchor < part.first && part.first <= part.last && part.last - start <= max_slots,
               "overlapping or oversized archive history");
        for (const auto &entry : fs::directory_iterator(path)) {
            auto file = entry.path().filename();
            ensure(file == "manifest.tsv" || file == "blocks" || file == "envelopes" ||
                       (columns && file == "columns"),
                   "unsupported archive entry");
        }
        auto account = [&](const fs::path &file, u64 cap) {
            auto stamp = inspect(file, cap);
            ensure(fs::hard_link_count(file) == 1, "shared archive file");
            part.bytes = add(part.bytes, stamp.bytes);
            return stamp;
        };
        for (bool block : {true, false}) {
            auto objects = path / (block ? "blocks" : "envelopes");
            directory(objects);
            for (const auto &entry : fs::directory_iterator(objects)) {
                auto file = entry.path();
                auto stem = file.stem().string();
                auto slot = number(stem);
                ensure(file.extension() == ".ssz" &&
                           (block ? stem.size() == 20 && part.first <= slot && slot <= part.last
                                  : stem == std::to_string(slot) &&
                                        (slot == anchor || part.blocks.contains(slot))),
                       "unlisted archive object");
                auto &index = block ? part.blocks : part.envelopes;
                ensure(index.emplace(slot, account(file, limit)).second, "duplicate archive object");
            }
        }
        const auto store = path / "columns";
        if (columns && fs::exists(fs::symlink_status(store))) {
            directory(store);
            for (const auto &entry : fs::directory_iterator(store)) {
                auto file = entry.path();
                auto slot = number(file.stem().string());
                ensure(file.filename() == std::to_string(slot) + ".ssz" &&
                           (part.blocks.contains(slot) || part.envelopes.contains(slot)),
                       "unlisted archive column object");
                ensure(part.columns.emplace(slot, account(file, max_column_bytes)).second,
                       "duplicate archive column object");
            }
            ensure(!part.columns.empty(), "empty archive column store");
        }
        part.manifest = account(path / "manifest.tsv", 512 * (part.blocks.size() + 2));
        part.manifest_digest = sha256(read_file(path / "manifest.tsv"));
        anchor = part.last;
    }
    return parts;
}

Buffer read_columns(const fs::path &file, const Stamp &stamp) {
    ensure(inspect(file, max_column_bytes) == stamp && fs::hard_link_count(file) == 1,
           "archive column file changed");
    // Never allocate more than the inventory size, even if the snapshot changes.
    Buffer raw(stamp.bytes);
    std::ifstream in(file, std::ios::binary);
    ensure(in.read(reinterpret_cast<char *>(raw.data()), raw.size()) &&
               in.peek() == std::ifstream::traits_type::eof() && !in.bad(),
           "cannot read exact archive column list");
    return raw;
}

struct ColumnChecks {
    Kzg kzg;
    const ColumnSchedule &schedule;
    std::map<fs::path, Root> verified;
    u64 proofs{};

    ColumnChecks(const fs::path &setup, const ColumnSchedule &policy) : kzg(setup), schedule(policy) {}

    void check(const Segment &part, const Spec &s, u64 slot, const Root &root,
               std::span<const Pubkey> keys, const SignedBeaconBlockHeader *fulu = nullptr) {
        // Fulu attaches columns to the block. Gloas stores them alongside
        // each checked envelope, including an anchor resolved in a later range.
        if (keys.empty() || (!fulu && !part.envelopes.contains(slot)))
            return;
        const auto it = part.columns.find(slot);
        ensure(it != part.columns.end(), "missing required archive columns");
        // The same block can be the previous tip and the new anchor. Each
        // copy is independently bound to the selection for its own range.
        const auto &indices = std::prev(schedule.upper_bound(part.anchor))->second;
        auto width = fulu ? fulu_column_sidecar_width(s, root, slot, keys.size())
                          : column_sidecar_width(s, root, slot, keys);
        ensure(it->second.bytes == indices.size() * (4 + width), "wrong archive column list size");
        auto file = part.path / "columns" / (std::to_string(slot) + ".ssz");
        auto raw = read_columns(file, it->second);
        auto rows = verify_column_subset(s, root, slot, keys, indices, raw, kzg, fulu);
        for (usize i = 0; i < indices.size(); ++i)
            ensure(rows[i].index == indices[i], "archive columns out of order");
        ensure(verified.emplace(file, sha256(raw)).second, "repeated archive column verification");
        proofs = add(proofs, multiply(indices.size(), keys.size()));
    }
};

void sync_directory(const fs::path &dir) {
    int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    ensure(fd >= 0, "cannot open export directory");
    int rc = fsync(fd);
    ensure(close(fd) == 0 && rc == 0, "export directory sync failed");
}

// A private sibling can be removed on failure without ever touching the
// source or a path that another writer published at the destination.
class Export {
    fs::path target, staging;

    static void write_checked(const fs::path &path, const Buffer &bytes) {
        publish(path, bytes);
        ensure(fs::hard_link_count(path) == 1 && read_file(path) == bytes, "export copy mismatch");
    }

  public:
    Export(const fs::path &source, fs::path dest) {
        if (dest.filename().empty())
            dest = dest.parent_path();
        ensure(dest.has_filename() && dest.filename() != "." && dest.filename() != "..",
               "expected a new export directory");
        auto parent = fs::canonical(fs::absolute(dest).parent_path());
        directory(parent);
        for (auto dir = parent;; dir = dir.parent_path()) {
            ensure(!fs::equivalent(dir, source), "export must be outside the source archive");
            if (dir == dir.root_path())
                break;
        }
        target = parent / dest.filename();
        ensure(!fs::exists(fs::symlink_status(target)), "export destination already exists");
    }
    Export(const Export &) = delete;
    ~Export() {
        std::error_code ignored;
        if (!staging.empty())
            fs::remove_all(staging, ignored);
    }
    void begin() {
        auto pattern = (target.parent_path() / ".retention-XXXXXX").string();
        ensure(mkdtemp(pattern.data()), "cannot stage export");
        staging = pattern;
        ensure(fs::create_directory(staging / "ranges"), "cannot create export ranges");
    }
    fs::path copy(const ArchiveResponder &archive, const Segment &part,
                  const std::optional<ColumnChecks> &columns) const {
        auto dst = staging / "ranges" / part.path.filename();
        ensure(fs::create_directory(dst), "cannot create export range");
        for (bool block : {true, false}) {
            auto dir = dst / (block ? "blocks" : "envelopes");
            ensure(fs::create_directory(dir), "cannot create export object directory");
            for (const auto &[slot, stamp] : block ? part.blocks : part.envelopes) {
                // Reauthenticate the source against the full replay, including
                // witnesses before the restart and recovered anchor envelopes.
                auto bytes = block ? archive.block_at(slot) : archive.envelope_at(slot);
                ensure(bytes && bytes->size() == stamp.bytes, "missing verified export object");
                auto stem = std::to_string(slot);
                if (block)
                    stem.insert(0, 20 - stem.size(), '0');
                write_checked(dir / (stem + ".ssz"), *bytes);
            }
            sync_directory(dir);
        }
        if (!part.columns.empty()) {
            auto dir = dst / "columns";
            ensure(columns && fs::create_directory(dir), "cannot create export column directory");
            for (const auto &[slot, stamp] : part.columns) {
                auto file = part.path / "columns" / (std::to_string(slot) + ".ssz");
                auto raw = read_columns(file, stamp);
                ensure(sha256(raw) == columns->verified.at(file), "archive columns changed after replay");
                write_checked(dir / file.filename(), raw);
            }
            sync_directory(dir);
        }
        auto manifest = read_file(part.path / "manifest.tsv");
        ensure(sha256(manifest) == part.manifest_digest, "archive manifest changed during replay");
        write_checked(dst / "manifest.tsv", manifest);
        sync_directory(dst);
        return dst;
    }
    void commit() {
        sync_directory(staging / "ranges");
        sync_directory(staging);
        // Ordinary rename could replace an empty directory created since preflight.
#if defined(__APPLE__)
        int rc = renameatx_np(AT_FDCWD, staging.c_str(), AT_FDCWD, target.c_str(), RENAME_EXCL);
#elif defined(__linux__)
        int rc = renameat2(AT_FDCWD, staging.c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE);
#else
        int rc = -1;
#endif
        ensure(rc == 0, "cannot publish new export directory");
        staging.clear();
        sync_directory(target.parent_path());
    }
};

// The block at an epoch boundary may be the last block before a missed
// slot. Its first actual child must then be strictly after the boundary.
u64 witness(const ArchiveResponder &archive, const Checkpoint &cp, u64 width, u64 start, u64 at) {
    auto slot = archive.block_slot(cp.root);
    auto child = archive.block_slot(cp.root, true);
    auto boundary = multiply(cp.epoch, width);
    ensure(cp.epoch && slot && *slot > start && *slot <= boundary && boundary < at && child &&
               *child > boundary,
           "missing signed finalized checkpoint witness");
    return *slot;
}

struct Inputs {
    fs::path config, dir, initial, retained;
    Root start_root, retained_root, target;
    fs::path output, setup;
    ColumnSchedule schedule;
};
void plan(const Inputs &in) {
    std::optional<Export> output;
    if (!in.output.empty())
        output.emplace(in.dir, in.output);
    const auto config = inspect(in.config, 1 << 20);
    const auto initial = inspect(in.initial, 1ull << 30);
    const auto retained = inspect(in.retained, 1ull << 30);
    auto network = read_network(text(in.config));
    ensure(network.checks_signatures && network.slots_per_epoch && network.max_payload_size &&
               network.max_payload_size <= (64u << 20),
           "invalid archive network");
    auto start = load_state(network, read_file(in.initial));
    const u64 anchor = start.slot;
    auto restart = network;
    auto state = load_state(restart, read_file(in.retained));
    const u64 cut = state.slot;
    ensure(start.latest_block_header.slot == anchor && cut > anchor &&
               state.latest_block_header.slot == cut && state.latest_block_header.state_root == Root{},
           "expected a later post-block checkpoint");
    ensure(hash_tree_root(restart, state) == in.retained_root, "retained state root mismatch");
    const auto head = latest_root(restart, state, in.retained_root);
    auto parts = inventory(in.dir, anchor, network.max_payload_size, !in.setup.empty());
    std::vector<fs::path> paths;
    usize cut_index = parts.size(), blocks = 0, lists = 0;
    auto change = std::next(in.schedule.begin());
    for (const auto &part : parts) {
        if (part.anchor != anchor && change != in.schedule.end() && change->first == part.anchor)
            ++change;
        if (part.last == cut)
            cut_index = paths.size();
        paths.push_back(part.path);
        blocks += part.blocks.size();
        lists += part.columns.size();
    }
    ensure(change == in.schedule.end(), "column selection must change at a later range anchor");
    ensure(cut_index + 1 < parts.size(), "retained checkpoint must end a nonterminal range");
    const auto tip = parts.back().last;
    Checkpoint final{}, first_final{};
    u64 first_observed = 0;
    usize seen = 0, range = 0;
    std::optional<ColumnChecks> columns;
    if (!in.setup.empty()) {
        inspect(in.setup, 4u << 20);
        columns.emplace(in.setup, in.schedule);
    }
    // The initial checkpoint has no signed block in these ranges. Its
    // trusted Gloas bid can still be the first verified anchor envelope.
    auto anchor_keys = start.latest_execution_payload_bid.blob_kzg_commitments;
    auto anchor_head = latest_root(network, start, in.start_root);
    ArchiveResponder archive(network, std::move(start), in.start_root, in.target, paths,
                             [&](const Spec &s, const BeaconState &post, const Root &root, View raw) {
                                 ++seen;
                                 ensure(final.epoch <= post.finalized_checkpoint.epoch,
                                        "archive finality moved backwards");
                                 final = post.finalized_checkpoint;
                                 if (post.slot >= cut && !first_observed &&
                                     (final.epoch || final.root != Root{})) {
                                     first_final = final;
                                     first_observed = post.slot;
                                 }
                                 if (!columns)
                                     return;
                                 if (post.slot > parts.at(range).last)
                                     ++range;
                                 const auto &part = parts.at(range);
                                 if (s.fork == Fork::Fulu) {
                                     auto block = decode<SignedBeaconBlock>(s, raw);
                                     SignedBeaconBlockHeader header{post.latest_block_header,
                                                                     block.signature};
                                     header.message.state_root = block.message.state_root;
                                     columns->check(part, s, post.slot, root,
                                                    block.message.body.blob_kzg_commitments.items(),
                                                    &header);
                                 } else if (s.has(Fork::Gloas)) {
                                     const auto &bid = post.latest_execution_payload_bid;
                                     auto keys = std::span(bid.blob_kzg_commitments.items());
                                     columns->check(part, s, post.slot, root, keys);
                                     if (part.last == post.slot && range + 1 < parts.size())
                                         columns->check(parts[range + 1], s, post.slot, root, keys);
                                 }
                             });
    if (columns) {
        if (anchor && network.has(Fork::Gloas))
            columns->check(parts.front(), network, anchor, anchor_head, anchor_keys.items());
        ensure(columns->verified.size() == lists, "unverified archive column object");
    }
    ensure(seen == blocks, "unlisted archive blocks");
    ensure(archive.block_slot(head) == cut, "retained checkpoint is off the selected branch");
    auto finalized = witness(archive, final, network.slots_per_epoch, anchor, tip);
    ensure(cut <= finalized, "retained checkpoint is not finalized");

    // Require local signed evidence for all selected ePBS payloads, including
    // one recovered as the anchor envelope in the following range.
    if (anchor && network.has(Fork::Gloas) && archive.columns_in_range(anchor))
        ensure(parts.front().envelopes.contains(anchor), "missing signed anchor envelope");
    for (usize i = 0; i < parts.size(); ++i) {
        const auto &part = parts[i];
        for (const auto &block : part.blocks) {
            const auto slot = block.first;
            if (network.fork_at(slot / network.slots_per_epoch) < Fork::Gloas ||
                (slot != tip && !archive.columns_in_range(slot)))
                continue;
            ensure(part.envelopes.contains(slot) ||
                       (slot == part.last && i + 1 < parts.size() &&
                        parts[i + 1].envelopes.contains(slot)),
                   "missing signed payload envelope");
        }
    }

    // Keep the first post-genesis finality witness Chain::remember_checkpoint
    // can need at or after restart, even if it predates the retained state.
    auto oldest = witness(archive, first_final, network.slots_per_epoch, anchor, first_observed);
    auto keep = std::min(cut, oldest);
    ensure(keep == cut || first_observed - keep <= network.slots_per_historical_root,
           "restart finality witness outside block root history");
    if (output) {
        output->begin();
        for (usize i = 0; i < parts.size(); ++i)
            if (parts[i].last >= keep)
                paths[i] = output->copy(archive, parts[i], columns);
    }
    // In export mode, replay the staged suffix rather than the source again.
    ArchiveResponder suffix(restart, std::move(state), in.retained_root, in.target,
                            std::span(paths).subspan(cut_index + 1));
    ensure(suffix.block_slot(in.target) == tip, "restart did not reproduce archive tip");
    ensure(config == inspect(in.config, 1 << 20) && initial == inspect(in.initial, 1ull << 30) &&
               retained == inspect(in.retained, 1ull << 30) &&
               parts == inventory(in.dir, anchor, network.max_payload_size, bool(columns)),
           "archive inputs changed during replay");

    usize candidates = 0;
    u64 candidate_bytes = 0, retained_bytes = 0;
    for (const auto &part : parts) {
        if (part.last < keep) {
            ++candidates;
            candidate_bytes = add(candidate_bytes, part.bytes);
        } else
            retained_bytes = add(retained_bytes, part.bytes);
    }
    if (output)
        output->commit();
    std::cout << (output ? "mode export" : "mode plan") << "\ntarget_slot " << tip
              << " target_root " << hex(in.target)
              << "\nfinalized_epoch " << final.epoch << " finalized_slot " << finalized
              << " finalized_root " << hex(final.root) << "\nrestart_slot " << cut
              << " restart_root " << hex(head) << " keep_from_block " << keep
              << "\ncandidate_ranges " << candidates << " candidate_bytes " << candidate_bytes
              << " retained_ranges " << parts.size() - candidates << " retained_bytes "
              << retained_bytes << '\n';
    if (columns)
        std::cout << "verified_columns " << multiply(lists, follow_column_count) << " cell_proofs "
                  << columns->proofs << '\n';
    std::cout << "action\trange\tblocks\tenvelopes\tbytes\n";
    for (const auto &part : parts)
        std::cout << (part.last < keep ? "candidate" : "retain") << '\t'
                  << part.path.filename().string() << '\t' << part.blocks.size() << '\t'
                  << part.envelopes.size() << '\t' << part.bytes << '\n';
}
} // namespace

int main(int argc, char **argv) try {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage << "\nPlan by default. Export only to a new directory outside the "
                              "offline archive snapshot.\nColumn changes begin at later range "
                              "anchors in strictly increasing order.\n";
        return 0;
    }
    std::map<std::string_view, std::string_view> flags;
    ColumnSchedule schedule{{0, default_column_indices}};
    std::vector<fs::path> files;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (!arg.starts_with("-"))
            files.emplace_back(arg);
        else if (arg == "--column-indices-from") {
            ensure(argc - i > 2 && schedule.size() < max_ranges,
                   "expected a column selection start slot and list within the range limit");
            std::string_view raw = argv[++i];
            auto slot = number(raw);
            ensure(raw == std::to_string(slot) && slot > schedule.rbegin()->first,
                   "column selection start slots must be canonical and strictly increasing");
            schedule.emplace(slot, parse_column_indices(argv[++i]));
        } else {
            ensure((arg == "--config" || arg == "--archive-dir" || arg == "--state-root" ||
                    arg == "--retain-state-root" || arg == "--target-root" || arg == "--export-dir" ||
                    arg == "--require-columns" || arg == "--column-indices") &&
                       ++i < argc && *argv[i] && flags.emplace(arg, argv[i]).second,
                   "unknown, missing or duplicate retention option");
        }
    }
    ensure(flags.size() == 5u + flags.contains("--export-dir") + flags.contains("--require-columns") +
                               flags.contains("--column-indices") &&
               files.size() == 2, usage);
    ensure(schedule.size() == 1 || flags.contains("--require-columns"),
           "--column-indices-from requires --require-columns");
    if (flags.contains("--column-indices")) {
        ensure(flags.contains("--require-columns"), "--column-indices requires --require-columns");
        schedule.at(0) = parse_column_indices(flags.at("--column-indices"));
    }
    auto dir = fs::path(flags.at("--archive-dir"));
    if (dir.filename().empty())
        dir = dir.parent_path();
    ensure(dir.has_filename() && dir.filename() != "." && dir.filename() != "..",
           "expected a dedicated archive directory");
    set_threads(2);
    plan({fs::path(flags.at("--config")), dir, files[0], files[1],
          parse_root(flags.at("--state-root")), parse_root(flags.at("--retain-state-root")),
          parse_root(flags.at("--target-root")), fs::path(flags["--export-dir"]),
          fs::path(flags["--require-columns"]), std::move(schedule)});
} catch (const std::exception &error) {
    std::cerr << "archive-retention: " << error.what() << '\n';
    return 1;
}
