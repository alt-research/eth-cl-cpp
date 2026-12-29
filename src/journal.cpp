// SPDX-License-Identifier: GPL-3.0-only
// eth-cl-rattle validator_core/{frames,journal,leaves} and keystore::pq_name.
// Only a canonical, single-key snapshot can be opened, never a partial frame.
#include "cl/journal.hpp"
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <mutex>
#include <optional>
#include <string>

namespace cl {
namespace {
using std::string;
using std::string_view;
constexpr auto pending = "attester.receipt.new";
constexpr auto receipt_file = "attester.receipt";
constexpr auto signed_file = "signed.journal";
constexpr auto leaves_file = "leaves.journal";
constexpr string_view leaf_magic = "xmss leaves 1\n";
constexpr string_view receipt_magic = "eth-cl-cpp votes 1\n";
constexpr string_view mixed_magic = "eth-cl-cpp votes 2\n";
static_assert(mixed_magic.size() == receipt_magic.size());
constexpr u64 max_leaves = 1ULL << 20;
constexpr int safe_open = O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;

struct Fd {
    int fd;
    explicit Fd(int f) : fd(f) { ensure(f >= 0, "cannot open validator data or protection file"); }
    Fd(const Fd &) = delete;
    ~Fd() {
        if (fd >= 0)
            close(fd);
    }
};
void regular(int fd) {
    struct stat st{};
    ensure(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1, "unsafe protection file");
}
void same_file(int dir, const char *name, int fd) {
    struct stat a{}, b{};
    ensure(fstat(fd, &a) == 0 && fstatat(dir, name, &b, AT_SYMLINK_NOFOLLOW) == 0 &&
               a.st_dev == b.st_dev && a.st_ino == b.st_ino,
           "validator directory or lock changed");
}
bool missing(int dir, const char *name) {
    struct stat st{};
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0)
        return false;
    ensure(errno == ENOENT, "cannot check protection path");
    return true;
}
Buffer read_record(int dir, const char *name) {
    Fd file(openat(dir, name, O_RDONLY | safe_open));
    regular(file.fd);
    // A single-key snapshot fits in 1 KiB. Never accept a truncated prefix.
    Buffer out(4097);
    usize pos = 0;
    while (pos < out.size()) {
        auto n = read(file.fd, out.data() + pos, out.size() - pos);
        if (n < 0 && errno == EINTR)
            continue;
        ensure(n >= 0, "journal read failed");
        if (!n)
            break;
        pos += usize(n);
    }
    ensure(pos && pos < out.size(), "empty or oversized journal");
    out.resize(pos);
    return out;
}
void replace(int dir, const char *name, View data) {
    // A failed write leaves a detectable pending file. No automatic repair.
    Fd file(openat(dir, pending, O_WRONLY | O_CREAT | O_EXCL | safe_open, 0600));
    while (!data.empty()) {
        auto n = write(file.fd, data.data(), data.size());
        if (n < 0 && errno == EINTR)
            continue;
        ensure(n > 0, "journal write failed");
        data = data.subspan(usize(n));
    }
    ensure(fsync(file.fd) == 0, "journal file sync failed");
#ifdef __APPLE__
    ensure(fcntl(file.fd, F_FULLFSYNC) == 0, "journal disk flush failed");
#endif
    ensure(close(std::exchange(file.fd, -1)) == 0, "journal close failed");
    ensure(renameat(dir, pending, dir, name) == 0, "journal rename failed");
    ensure(fsync(dir) == 0, "journal directory sync failed");
}
void word(Buffer &out, u64 n, unsigned bytes = 8) {
    for (unsigned i = 0; i < bytes; ++i)
        out.push_back(u8(n >> (8 * i)));
}
u64 number(View data, usize pos) {
    ensure(data.size() >= pos + 8, "truncated journal");
    u64 n = 0;
    for (unsigned i = 0; i < 8; ++i)
        n |= u64(data[pos + i]) << (8 * i);
    return n;
}
// Rattle frame zero has an 8-byte mark, u32 length and 8-byte checksum.
// The checksum commits to the length as a u64.
Buffer frame(string_view magic, string_view tag, const Root &network, View contents) {
    Buffer input(tag.begin(), tag.end());
    append(input, network);
    word(input, 0);
    auto mark = sha256(input);
    View prefix = View(mark).first(8);
    Buffer check(prefix.begin(), prefix.end());
    word(check, contents.size());
    append(check, contents);
    auto digest = sha256(check);
    Buffer out(magic.begin(), magic.end());
    append(out, network);
    append(out, prefix);
    word(out, contents.size(), 4);
    append(out, contents);
    append(out, View(digest).first(8));
    return out;
}
struct Record {
    Root network;
    PqPubkey key;
    u64 capacity = 0, used = 0, source = 0, target = 0;
    u64 ptc_count = 0, last_ptc_slot = 0;
    bool has_votes() const { return used > ptc_count; }
    Buffer leaves() const {
        Buffer body(key.begin(), key.end());
        word(body, capacity);
        word(body, used);
        return frame(leaf_magic, "leaves", network, body);
    }
    Buffer votes() const {
        // EIP-3076 minimal history without a signing root forbids even a
        // duplicate target on handoff. Rattle pads its PQ key on the left.
        string json = R"({"metadata":{"interchange_format_version":"5","genesis_validators_root":")" +
                      hex(network) + R"("},"data":[)";
        if (has_votes()) {
            Bytes<48> name{};
            std::copy(key.begin(), key.end(), name.begin() + 8);
            json += R"({"pubkey":")" + hex(name) +
                    R"(","signed_blocks":[],"signed_attestations":[{"source_epoch":")" +
                    std::to_string(source) + R"(","target_epoch":")" + std::to_string(target) +
                    R"("}]})";
        }
        json += "]}";
        return frame("validator journal 1\n", "mark", network,
                     {reinterpret_cast<const u8 *>(json.data()), json.size()});
    }
    Buffer receipt() const {
        // Keep attester-only files byte-identical. Older binaries reject v2
        // due to their exact canonical receipt comparison.
        const auto magic = ptc_count ? mixed_magic : receipt_magic;
        Buffer bytes(magic.begin(), magic.end());
        word(bytes, source);
        word(bytes, target);
        if (ptc_count) {
            word(bytes, ptc_count);
            word(bytes, last_ptc_slot);
        }
        append(bytes, sha256(votes()));
        append(bytes, sha256(leaves()));
        append(bytes, sha256(bytes));
        return bytes;
    }
};
} // namespace

struct LeafJournal::Impl {
    fs::path path;
    Fd dir, lock;
    pid_t owner = getpid();
    std::mutex mutex;
    Record last;
    bool healthy = true;

    void check_paths() const {
        same_file(AT_FDCWD, path.c_str(), dir.fd);
        same_file(dir.fd, "lock", lock.fd);
        regular(lock.fd);
        for (auto name : {pending, "signed.journal.new", "leaves.journal.new"})
            ensure(missing(dir.fd, name), "unfinished safety write");
    }
    void verify() const {
        check_paths();
        ensure(read_record(dir.fd, leaves_file) == last.leaves(), "leaf journal mismatch");
        ensure(read_record(dir.fd, signed_file) == last.votes(), "slashing journal mismatch");
        ensure(last.used ? read_record(dir.fd, receipt_file) == last.receipt()
                         : missing(dir.fd, receipt_file),
               "reservation receipt mismatch");
    }
    Impl(const fs::path &folder, const Root &network, const PqPubkey &key)
        : path(fs::absolute(folder)), dir(open(path.c_str(), O_RDONLY | O_DIRECTORY | safe_open)),
          lock(openat(dir.fd, "lock", O_RDWR | safe_open)), last{network, key} {
        regular(lock.fd);
        ensure(flock(lock.fd, LOCK_EX | LOCK_NB) == 0, "validator folder locked");
        check_paths();
        auto data = read_record(dir.fd, leaves_file);
        const auto pos = leaf_magic.size() + network.size() + 12 + key.size();
        last.capacity = number(data, pos);
        last.used = number(data, pos + 8);
        ensure(last.capacity && last.capacity <= (1ULL << 32) &&
                   last.used <= std::min(last.capacity, max_leaves),
               "invalid leaf bounds");
        if (last.used) {
            auto receipt = read_record(dir.fd, receipt_file);
            last.source = number(receipt, receipt_magic.size());
            last.target = number(receipt, receipt_magic.size() + 8);
            if (string_view(reinterpret_cast<const char *>(receipt.data()), receipt.size())
                    .starts_with(mixed_magic)) {
                last.ptc_count = number(receipt, mixed_magic.size() + 16);
                last.last_ptc_slot = number(receipt, mixed_magic.size() + 24);
                ensure(last.ptc_count && last.ptc_count <= last.used &&
                           last.ptc_count - 1 <= last.last_ptc_slot,
                       "invalid PTC history");
            }
            ensure(last.has_votes()
                       ? last.source <= last.target && last.used - last.ptc_count - 1 <= last.target
                       : !last.source && !last.target,
                   "invalid vote history");
        }
        verify();
    }
    u64 reserve(u64 source, u64 target, std::optional<u64> ptc_slot = {}) {
        ensure(getpid() == owner, "inherited signer lock");
        std::lock_guard guard(mutex);
        ensure(healthy, "previous journal error");
        if (ptc_slot)
            ensure(!last.ptc_count || *ptc_slot > last.last_ptc_slot, "unsafe PTC vote");
        else
            ensure(source <= target &&
                       (!last.has_votes() || (source >= last.source && target > last.target)),
                   "unsafe attestation");
        ensure(last.used < std::min(last.capacity, max_leaves), "leaf budget exhausted");
        healthy = false;
        verify();
        const u64 leaf = last.used;
        ++last.used;
        // An interrupted commit either advanced protection without signing,
        // or left inconsistent records. Never return an uncertain reservation.
        if (ptc_slot) {
            ++last.ptc_count;
            last.last_ptc_slot = *ptc_slot;
        } else {
            last.source = source;
            last.target = target;
            replace(dir.fd, signed_file, last.votes());
        }
        replace(dir.fd, leaves_file, last.leaves());
        replace(dir.fd, receipt_file, last.receipt());
        verify();
        healthy = true;
        return leaf;
    }
};
LeafJournal::LeafJournal(const fs::path &dir, const Root &network, const PqPubkey &key)
    : impl(std::make_unique<Impl>(dir, network, key)) {}
LeafJournal::~LeafJournal() = default;
bool LeafJournal::matches(const Root &genesis, const PqPubkey &pubkey) const {
    return impl->last.network == genesis && impl->last.key == pubkey;
}
u64 LeafJournal::reserve(u64 source, u64 target) {
    return impl->reserve(source, target);
}
u64 LeafJournal::reserve_ptc(u64 slot) {
    return impl->reserve(0, 0, slot);
}
} // namespace cl
