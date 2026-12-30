// SPDX-License-Identifier: GPL-3.0-only
#include "cl/types.hpp"
#include <hashtree.h>
#include <blst.h>
#include <thread>
#include <condition_variable>
#include <mutex>
#include <memory>
#include <atomic>
namespace cl {
void hash_pairs(Root *out, const Root *in, usize pairs) {
    static const bool ready = []() {
        hashtree_init(nullptr);
        return true;
    }();
    (void)ready;
    hashtree_hash(reinterpret_cast<u8 *>(out), reinterpret_cast<const u8 *>(in), pairs);
}
// A fixed Izar signature occupies 71 SSZ chunks, including a partial last
// chunk. Batch each tree level and supply the zero subtree at its own depth.
// The two buffers never overlap, even for backends that read a full batch.
Root Codec<PqSignature>::root(const Spec &, const PqSignature &signature) {
    constexpr usize chunks = (sizeof(PqSignature) + 31) / 32;
    constexpr auto even = [](usize n) { return n + (n & 1); };
    alignas(64) std::array<Root, even(chunks)> leaves;
    alignas(64) std::array<Root, even((chunks + 1) / 2)> parents;
    leaves[chunks - 1] = {};
    std::memcpy(leaves.data(), signature.data(), signature.size());
    auto *in = leaves.data();
    auto *out = parents.data();
    unsigned depth = 0;
    for (usize n = chunks; n > 1; n = (n + 1) / 2, ++depth) {
        if (n & 1)
            in[n] = zero_hash(depth);
        hash_pairs(out, in, (n + 1) / 2);
        std::swap(in, out);
    }
    return *in;
}
// All eight fields of Validator are fixed. Interleave their tree levels
// across the page so hashtree can fill SIMD lanes even near the root.
void validator_leaves(std::span<const Validator> rows, Page &page) {
    if (rows.empty())
        return;
    ensure(rows.size() <= page.size(), "invalid validator page size");
    constexpr usize capacity = Page{}.size();
    alignas(64) std::array<Root, 8 * capacity> fields;
    alignas(64) std::array<Root, 4 * capacity> work;
    for (usize i = 0; i < rows.size(); ++i) {
        const auto &v = rows[i];
        std::memcpy(&work[i * 2], v.pubkey.data(), 48);
        std::memset(work[i * 2 + 1].data() + 16, 0, 16);
    }
    hash_pairs(page.data(), work.data(), rows.size());

    // The first pair (pubkey root, withdrawal credentials) is always hashed
    // per validator. Adjacent validators often share one or more of the
    // remaining pairs. Reuse an index only if both SSZ fields are identical.
    struct Pairs {
        usize balance, activation, exit;
    };
    std::array<Pairs, capacity> refs;
    Pairs last{};
    usize count = rows.size();
    auto numbers = [&](u64 a, u64 b) {
        fields[2 * count] = number_chunk(a);
        fields[2 * count + 1] = number_chunk(b);
        return count++;
    };
    for (usize i = 0; i < rows.size(); ++i) {
        const auto &v = rows[i];
        fields[2 * i] = page[i];
        fields[2 * i + 1] = v.withdrawal_credentials;
        const auto *p = i ? &rows[i - 1] : nullptr;
        if (!p || p->effective_balance != v.effective_balance || p->slashed != v.slashed)
            last.balance = numbers(v.effective_balance, v.slashed);
        if (!p || p->activation_eligibility_epoch != v.activation_eligibility_epoch ||
            p->activation_epoch != v.activation_epoch)
            last.activation = numbers(v.activation_eligibility_epoch, v.activation_epoch);
        if (!p || p->exit_epoch != v.exit_epoch || p->withdrawable_epoch != v.withdrawable_epoch)
            last.exit = numbers(v.exit_epoch, v.withdrawable_epoch);
        refs[i] = last;
    }
    hash_pairs(work.data(), fields.data(), count);

    // Keep one left subtree per validator and one right subtree per run
    // of identical epoch fields. The indices never escape this page.
    std::array<usize, capacity> epochs;
    count = rows.size();
    for (usize i = 0; i < rows.size(); ++i) {
        fields[2 * i] = work[i];
        fields[2 * i + 1] = work[refs[i].balance];
        if (!i || refs[i].activation != refs[i - 1].activation || refs[i].exit != refs[i - 1].exit) {
            fields[2 * count] = work[refs[i].activation];
            fields[2 * count + 1] = work[refs[i].exit];
            ++count;
        }
        epochs[i] = count - 1;
    }
    hash_pairs(work.data(), fields.data(), count);
    for (usize i = 0; i < rows.size(); ++i) {
        fields[2 * i] = work[i];
        fields[2 * i + 1] = work[epochs[i]];
    }
    hash_pairs(page.data(), fields.data(), rows.size());
}
// Collapse a contiguous range of page roots in SIMD batches. A missing
// sibling at level k is the zero hash for 64 * 2^k leaves.
Root page_tree(std::span<const Root> roots, unsigned depth) {
    ensure(!roots.empty(), "empty page range");
    if (roots.size() < 16)
        return subtree(0, roots.size(), depth, [&](usize i) { return roots[i]; }, 6);
    thread_local std::vector<Root> scratch;
    scratch.resize(roots.size() + 2);
    auto *a = scratch.data();
    auto *b = a + roots.size() / 2 + 1;
    auto *input = roots.data();
    usize n = roots.size();
    unsigned level = 0;
    while (n > 1) {
        auto *next = level % 2 ? b : a;
        hash_pairs(next, input, n / 2);
        if (n & 1)
            next[n / 2] = pair_hash(input[n - 1], zero_hash(level + 6));
        n = (n + 1) / 2;
        ++level;
        input = next;
    }
    auto root = input[0];
    while (level < depth)
        root = pair_hash(root, zero_hash(6 + level++));
    return root;
}
Root sha256(View data) {
    Root r;
    blst_sha256(r.data(), data.data(), data.size());
    return r;
}
Root pair_hash(const Root &a, const Root &b) {
    Bytes<64> in;
    std::memcpy(in.data(), a.data(), 32);
    std::memcpy(in.data() + 32, b.data(), 32);
    return sha256(in);
}
const Root &zero_hash(unsigned d) {
    static const auto zeros = [] {
        std::array<Root, 65> z{};
        for (usize i = 1; i < z.size(); ++i)
            z[i] = pair_hash(z[i - 1], z[i - 1]);
        return z;
    }();
    return zeros.at(d);
}
static std::atomic<unsigned> workers{std::clamp(std::thread::hardware_concurrency(), 1u, 16u)};
void set_threads(unsigned n) {
    ensure(n >= 1 && n <= 256, "threads must be 1..256");
    workers = n;
}
// Each calling thread owns a pool. Jobs never outlive the synchronous call,
// including on a failed signature check. The caller runs one slice too.
namespace {
using Work = std::function<void(usize, usize)>;
// The caller's slice must not overwrite its active pool's job. The other
// slices must not create private pools and multiply the worker budget.
thread_local bool in_slice = false;
struct SliceGuard {
    SliceGuard() { in_slice = true; }
    ~SliceGuard() { in_slice = false; }
};
class Pool {
    std::vector<std::thread> threads;
    std::mutex mutex;
    std::condition_variable start, done;
    const Work *work = nullptr;
    usize length = 0, generation = 0, pending = 0;
    bool stop = false;
    std::exception_ptr failure;
    void shutdown() {
        {
            std::lock_guard lock(mutex);
            stop = true;
        }
        start.notify_all();
        for (auto &worker : threads)
            worker.join();
    }
    void slice(usize i) {
        SliceGuard guard;
        const usize n = threads.size() + 1;
        try {
            (*work)(length *i / n, length * (i + 1) / n);
        } catch (...) {
            std::lock_guard lock(mutex);
            failure = std::current_exception();
        }
    }
    void loop(usize i) {
        usize seen = 0;
        std::unique_lock lock(mutex);
        for (;;) {
            start.wait(lock, [&] { return stop || generation != seen; });
            if (stop)
                return;
            seen = generation;
            lock.unlock();
            slice(i);
            lock.lock();
            if (!--pending)
                done.notify_one();
        }
    }

  public:
    explicit Pool(unsigned n) {
        threads.reserve(n - 1);
        try {
            for (unsigned i = 1; i < n; ++i)
                threads.emplace_back([this, i] { loop(i); });
        } catch (...) {
            shutdown();
            throw;
        }
    }
    ~Pool() { shutdown(); }
    usize size() const { return threads.size() + 1; }
    void run(usize n, const Work &fn) {
        {
            std::lock_guard lock(mutex);
            length = n;
            work = &fn;
            pending = threads.size();
            failure = nullptr;
            ++generation;
        }
        start.notify_all();
        slice(0);
        std::unique_lock lock(mutex);
        done.wait(lock, [this] { return pending == 0; });
        work = nullptr;
        if (failure)
            std::rethrow_exception(failure);
    }
};
} // namespace
void parallel_for(usize n, const Work &f) {
    const auto count = workers.load();
    if (in_slice || count == 1 || n <= 1) {
        f(0, n);
        return;
    }
    thread_local std::unique_ptr<Pool> pool;
    if (!pool || pool->size() != count)
        pool = std::make_unique<Pool>(count);
    pool->run(n, f);
}
} // namespace cl
