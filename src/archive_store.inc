// SPDX-License-Identifier: GPL-3.0-only
// Included only by node.cpp. Keep the node library usable without networking.
#include <cstdio>
#include <fstream>
#include <system_error>

namespace cl {
namespace {
std::string archive_slot(u64 slot) {
    auto digits = std::to_string(slot);
    return std::string(20 - digits.size(), '0') + digits;
}
[[noreturn]] void archive_error(const char *message) {
    throw std::system_error(errno, std::generic_category(), message);
}
void archive_finish(int fd) {
    if (fsync(fd) != 0) {
        int error = errno;
        close(fd);
        throw std::system_error(error, std::generic_category(), "archive sync");
    }
    if (close(fd) != 0)
        archive_error("archive close");
}
void archive_sync(const fs::path &dir) {
    int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
        archive_error("archive directory open");
    archive_finish(fd);
}
int archive_create(const fs::path &path) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        archive_error("archive file create");
    return fd;
}
void archive_write(int fd, View bytes) {
    while (!bytes.empty()) {
        auto n = write(fd, bytes.data(), bytes.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            archive_error("archive file write");
        bytes = bytes.subspan(n);
    }
}
void archive_write(const fs::path &path, View bytes) {
    int fd = archive_create(path);
    try {
        archive_write(fd, bytes);
    } catch (...) {
        close(fd);
        throw;
    }
    archive_finish(fd);
}
bool same_bytes(const fs::path &left, const fs::path &right) {
    auto size = fs::file_size(left);
    if (size != fs::file_size(right))
        return false;
    std::ifstream a(left, std::ios::binary), b(right, std::ios::binary);
    std::array<char, 32768> x, y;
    while (size) {
        auto n = std::min<uintmax_t>(size, x.size());
        if (!a.read(x.data(), n) || !b.read(y.data(), n) || std::memcmp(x.data(), y.data(), n))
            return false;
        size -= n;
    }
    return true;
}
// Only recurse through our own private tree, never through foreign symlinks.
// Check both shape and bytes, including a preexisting manifest, on retries.
void same_range(const fs::path &staged, const fs::path &existing) {
    constexpr auto conflict = "archive range conflicts with existing data";
    ensure(fs::is_directory(fs::symlink_status(existing)), conflict);
    usize count = 0;
    for (const auto &entry : fs::directory_iterator(staged)) {
        ++count;
        auto other = existing / entry.path().filename();
        if (entry.is_directory())
            same_range(entry.path(), other);
        else
            ensure(fs::is_regular_file(fs::symlink_status(other)) && same_bytes(entry, other), conflict);
    }
    for (const auto &entry : fs::directory_iterator(existing)) {
        (void)entry;
        ensure(count > 0, conflict);
        --count;
    }
    ensure(count == 0, conflict);
}
} // namespace

class ArchiveStore {
    struct Record {
        u64 slot;
        Root block, state;
        const char *envelope = "none";
    };
    fs::path dir, staging, target;
    Record anchor, last;
    u64 first = 0;
    int manifest = -1;
    bool has_columns = false;
    void write_row(std::string_view row) {
        archive_write(manifest, {reinterpret_cast<const u8 *>(row.data()), row.size()});
    }
    void begin() {
        if (!staging.empty())
            return;
        fs::create_directories(dir);
        ensure(fs::is_directory(fs::symlink_status(dir)), "expected real archive directory");
        fs::create_directory(dir / "ranges");
        ensure(fs::is_directory(fs::symlink_status(dir / "ranges")), "expected real archive ranges");
        auto pattern = (dir / ".stage-XXXXXX").string();
        if (!mkdtemp(pattern.data()))
            archive_error("archive staging directory");
        staging = pattern;
        fs::create_directory(staging / "blocks");
        fs::create_directory(staging / "envelopes");
    }
    void discard() noexcept {
        if (!staging.empty()) {
            std::error_code ignored;
            fs::remove_all(staging, ignored);
            staging.clear();
        }
    }

  public:
    ArchiveStore(const fs::path &path, const fs::path &output, u64 slot, Root block, Root state)
        : dir(fs::absolute(path)), anchor{slot, block, state}, last(anchor) {
        if (!output.empty()) {
            auto relative =
                fs::weakly_canonical(fs::absolute(output)).lexically_relative(fs::weakly_canonical(dir));
            ensure(!relative.empty() && *relative.begin() == "..",
                   "checkpoint must be outside archive directory");
        }
    }
    ~ArchiveStore() {
        if (manifest >= 0)
            close(manifest);
        discard();
    }
    std::optional<Root> finalized_hash(Step &step) const {
        const auto &state = step.state;
        const auto &final = state.finalized_checkpoint;
        // If the boundary slot was missed, the ring records the preceding
        // block at every skipped slot. Never search outside retained history.
        if (final.epoch > step.current_epoch() || !state.slot)
            return {};
        u64 slot = step.start_of(final.epoch);
        auto oldest = saturating_sub(state.slot, step.s.slots_per_historical_root);
        if (slot < oldest || slot >= state.slot || step.block_root_at(slot) != final.root)
            return {};
        while (slot > oldest && step.block_root_at(slot - 1) == final.root)
            --slot;
        if (!slot || !fs::is_directory(fs::symlink_status(dir)) ||
            !fs::is_directory(fs::symlink_status(dir / "ranges")))
            return {};
        auto spec = step.s.at(step.s.fork_at(step.epoch_of(slot)));
        if (!spec.has(Fork::Bellatrix))
            return {};
        const auto key = archive_slot(slot);
        // Ranges from competing branches may overlap. Filenames select
        // candidates only. Recompute the SSZ root before using any EL hash.
        for (const auto &range : fs::directory_iterator(dir / "ranges")) {
            const auto name = range.path().filename().string();
            if (name.size() != 108 || name[20] != '-' || name[41] != '-' ||
                name.compare(0, 20, key) > 0 || name.compare(21, 20, key) < 0 ||
                !fs::is_directory(range.symlink_status()))
                continue;
            const auto blocks = range.path() / "blocks";
            const auto file = blocks / (key + ".ssz");
            if (!fs::is_directory(fs::symlink_status(blocks)) ||
                !fs::is_regular_file(fs::symlink_status(file)))
                continue;
            ensure(fs::file_size(file) <= spec.max_payload_size, "oversized archived finality block");
            auto block = decode<SignedBeaconBlock>(spec, read_file(file));
            if (block.message.slot != slot || hash_tree_root(spec, block.message) != final.root)
                continue;
            const auto &body = block.message.body;
            return spec.has(Fork::Gloas) ? body.signed_execution_payload_bid.message.parent_block_hash
                                         : body.execution_payload.block_hash;
        }
        return {};
    }
    void append(u64 slot, Root block, Root parent, Root state, View bytes, bool bid, bool engine) {
        ensure(slot > last.slot && parent == last.block, "discontinuous archive range");
        begin();
        archive_write(staging / "blocks" / (archive_slot(slot) + ".ssz"), bytes);
        if (!first) {
            first = slot;
            manifest = archive_create(staging / "manifest.tsv");
            write_row("# eth-cl-cpp-archive-v1\t" + std::to_string(anchor.slot) + "\t" +
                      hex(anchor.block) + "\t" + hex(anchor.state) + "\t" + anchor.envelope + "\t" +
                      (engine ? "engine" : "unchecked") +
                      "\nslot\tblock_root\tparent_root\tstate_root\tenvelope\n");
        } else
            write_row(std::string(last.envelope) + "\n");
        last = {slot, block, state, bid ? "pending" : "none"};
        write_row(std::to_string(slot) + "\t" + hex(block) + "\t" + hex(parent) + "\t" + hex(state) +
                  "\t");
    }
    // Write a deterministic SSZ list without retaining a whole block's
    // sidecars when the range requester uses a small buffer. A failed
    // stream leaves only private staging files for discard().
    void capture_columns(const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> keys,
                         const SignedBeaconBlockHeader *fulu, const ColumnSelection &selection,
                         const CheckColumns &check) {
        constexpr usize count = follow_column_count;
        check_column_indices(selection);
        const auto &record = first ? last : anchor;
        ensure(record.slot == slot && record.block == root &&
                   (fulu ? s.fork == Fork::Fulu && fulu->message.slot == slot &&
                               hash_tree_root(s, fulu->message) == root
                         : s.has(Fork::Gloas)),
               "unexpected archive column block");
        begin();
        if (!has_columns) {
            fs::create_directory(staging / "columns");
            has_columns = true;
        }
        int fd = archive_create(staging / "columns" / (std::to_string(slot) + ".ssz"));
        try {
            usize next = 0, width = 0;
            check(s, root, slot, keys, fulu, [&](std::span<const DataColumnSidecar> batch) {
                ensure(!batch.empty() && batch.size() <= count - next, "wrong archive column count");
                std::array<const DataColumnSidecar *, follow_column_limit> ordered{};
                for (const auto &column : batch) {
                    const bool matches = fulu ? column.signed_block_header == *fulu
                                              : column.slot == slot && column.beacon_block_root == root;
                    ensure(matches && column.index < ordered.size() && !ordered[column.index],
                           "wrong archive column batch");
                    ordered[column.index] = &column;
                }
                auto end = next + batch.size();
                for (; next < end; ++next) {
                    // Require the exact configured slice, including across
                    // batch boundaries. A missing index cannot be replaced
                    // by a duplicate or any other valid sidecar.
                    auto *column = ordered[selection[next]];
                    ensure(column, "wrong archive column batch");
                    auto bytes = encode(s, *column);
                    if (!next) {
                        width = bytes.size();
                        ensure(width <= (UINT32_MAX - 4 * count) / count,
                               "oversized archived column list");
                        Buffer offsets(4 * count);
                        for (usize i = 0; i < count; ++i)
                            offset_to(offsets, i * 4, offsets.size() + i * width);
                        archive_write(fd, offsets);
                    }
                    ensure(bytes.size() == width, "varying archive column width");
                    archive_write(fd, bytes);
                }
            });
            ensure(next == count, "incomplete archived column set");
        } catch (...) {
            close(fd);
            throw;
        }
        archive_finish(fd);
    }
    void resolve(u64 slot, View bytes) {
        // A resumed follower may recover the previous range's final envelope.
        // Keep it here and leave the previous range immutable.
        auto &record = first ? last : anchor;
        ensure(record.slot == slot, "unexpected archive envelope slot");
        if (!bytes.empty()) {
            begin();
            archive_write(staging / "envelopes" / (std::to_string(slot) + ".ssz"), bytes);
        }
        record.envelope = bytes.empty() ? "skipped" : "verified";
    }
    void prepare() {
        if (!first)
            return;
        target = dir / "ranges" /
                 (archive_slot(first) + "-" + archive_slot(last.slot) + "-" + hex(last.block));
        write_row(std::string(last.envelope) + "\n");
        archive_finish(std::exchange(manifest, -1));
        archive_sync(staging / "blocks");
        archive_sync(staging / "envelopes");
        if (has_columns)
            archive_sync(staging / "columns");
        archive_sync(staging);
        if (fs::exists(fs::symlink_status(target)))
            same_range(staging, target);
    }
    void publish() {
        if (!first)
            return;
        // A racing writer may have published between prepare and this point.
        // Ordinary rename could replace an existing empty directory.
#if defined(__APPLE__)
        int rc = renameatx_np(AT_FDCWD, staging.c_str(), AT_FDCWD, target.c_str(), RENAME_EXCL);
#elif defined(__linux__)
        int rc = renameat2(AT_FDCWD, staging.c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE);
#else
        int rc = -1;
        errno = ENOTSUP;
#endif
        if (rc != 0) {
            if (errno != EEXIST && errno != ENOTEMPTY)
                archive_error("archive publication");
            same_range(staging, target);
            discard();
        } else
            staging.clear();
        archive_sync(dir / "ranges");
        archive_sync(dir);
        first = 0;
        has_columns = false;
        anchor = {last.slot, last.block, last.state};
    }
};
} // namespace cl
