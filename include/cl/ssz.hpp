// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "hash.hpp"
#include "shape.hpp"
#include <memory>
#include <mutex>
#include <type_traits>
#include <utility>
namespace cl {
constexpr usize dynamic = SIZE_MAX;
inline u32 offset_at(View v, usize pos) {
    ensure(pos <= v.size() && 4 <= v.size() - pos, "truncated SSZ offset");
    u32 x;
    std::memcpy(&x, v.data() + pos, 4);
    return x;
}
inline void offset_to(Buffer &b, usize pos, usize n) {
    ensure(n <= UINT32_MAX, "SSZ object too large");
    auto x = u32(n);
    std::memcpy(b.data() + pos, &x, 4);
}
inline void append(Buffer &b, View v) {
    if (!v.empty())
        b.insert(b.end(), v.begin(), v.end());
}
struct Gaps {
    void gap() {}
};
template <class T> struct Codec;
template <class T> Root hash_tree_root(const Spec &s, const T &x) {
    return Codec<T>::root(s, x);
}
template <class T> T decode(const Spec &s, View b) {
    ensure(b.size() <= UINT32_MAX, "oversize SSZ input");
    T value{};
    Codec<T>::read(s, b, value);
    return value;
}
template <class T> Buffer encode(const Spec &s, const T &value) {
    Buffer b;
    Codec<T>::write(s, b, value);
    return b;
}
template <class T> T zero(const Spec &s) {
    T v{};
    Codec<T>::init(s, v);
    return v;
}
template <class T> struct Plain {
    static void init(const Spec &, T &) {}
    static constexpr usize fixed(const Spec &) { return sizeof(T); }
    static void read(const Spec &, View b, T &x) {
        ensure(b.size() == sizeof(T), "wrong SSZ field size");
        if constexpr (std::is_same_v<T, bool>)
            ensure(b[0] <= 1, "noncanonical SSZ boolean");
        std::memcpy(&x, b.data(), sizeof(T));
    }
    static void write(const Spec &, Buffer &b, const T &x) {
        append(b, {reinterpret_cast<const u8 *>(&x), sizeof(T)});
    }
    static Root root(const Spec &, const T &x) {
        View v{reinterpret_cast<const u8 *>(&x), sizeof(T)};
        if constexpr (sizeof(T) <= 32)
            return chunk(v);
        else
            return bytes_root(v, sizeof(T));
    }
};
template <> struct Codec<bool> : Plain<bool> {};
template <> struct Codec<u64> : Plain<u64> {};
template <> struct Codec<u8> : Plain<u8> {};
template <> struct Codec<u16> : Plain<u16> {};
template <> struct Codec<u32> : Plain<u32> {};
template <usize N> struct Codec<Bytes<N>> : Plain<Bytes<N>> {};
template <Shape S> struct Bits {
    Buffer bytes;
    usize length = 0;
    bool operator==(const Bits &) const = default;
    static Bits zeros(usize n) { return {Buffer(ceil_div(n, 8)), n}; }
    usize size() const { return length; }
    bool get(usize i) const { return i < length && ((bytes[i / 8] >> (i % 8)) & 1); }
    void set(usize i, bool bit) {
        ensure(i < length, "bit index out of range");
        set_bit(bytes, i, bit);
    }
    usize count() const {
        usize n = 0;
        for (auto b : bytes)
            n += std::popcount(b);
        return n;
    }
    View as_bytes() const { return bytes; }
};
template <Shape S> struct Codec<Bits<S>> {
    using T = Bits<S>;
    static void init(const Spec &s, T &x) {
        auto b = bounds(S, s);
        if (b.fixed)
            x = T::zeros(b.limit);
    }
    static usize fixed(const Spec &s) {
        auto b = bounds(S, s);
        return b.fixed ? ceil_div(b.limit, 8) : dynamic;
    }
    static void read(const Spec &s, View data, T &x) {
        auto b = bounds(S, s);
        usize n = b.limit;
        if (b.fixed) {
            ensure(data.size() == ceil_div(n, 8), "wrong bitvector length");
            if (n % 8)
                ensure(!(data.back() >> (n % 8)), "nonzero bitvector padding");
        } else {
            ensure(!data.empty() && data.back(), "bitlist missing delimiter");
            n = (data.size() - 1) * 8 + std::bit_width(data.back()) - 1;
            b.check(n);
        }
        x.length = n;
        x.bytes.assign(data.begin(), data.begin() + ceil_div(n, 8));
        if (!b.fixed && n % 8)
            x.bytes.back() ^= u8(1u << (n % 8));
    }
    static void write(const Spec &s, Buffer &data, const T &x) {
        auto b = bounds(S, s);
        b.check(x.length);
        append(data, x.bytes);
        if (!b.fixed) {
            if (!(x.length % 8))
                data.push_back(1);
            else
                data.back() |= u8(1u << (x.length % 8));
        }
    }
    static Root root(const Spec &s, const T &x) {
        auto b = bounds(S, s);
        b.check(x.length);
        auto r = bytes_root(x.bytes, ceil_div(b.limit, 8), b.progressive);
        return b.fixed ? r : pair_hash(r, number_chunk(x.length));
    }
};
// Most blocks leave validators, inactivity scores, slashing totals and
// Izar attesting sets unchanged. Sync rewards change a subset of balances.
// Snapshots may share rows, but never a writable reference or a Merkle cache.
// A vector moved in from outside may also have outstanding references.
template <class T> class RegistryRows {
    using Rows = std::vector<T>;
    std::shared_ptr<Rows> rows;
    bool exposed = false;

  public:
    RegistryRows() = default;
    RegistryRows(Rows v) : rows(std::make_shared<Rows>(std::move(v))), exposed(true) {}
    RegistryRows(const RegistryRows &x)
        : rows(x.rows && x.exposed ? std::make_shared<Rows>(*x.rows) : x.rows) {}
    RegistryRows(RegistryRows &&) noexcept = default;
    RegistryRows &operator=(RegistryRows &&) noexcept = default;
    RegistryRows &operator=(const RegistryRows &x) {
        if (this != &x)
            *this = RegistryRows(x);
        return *this;
    }
    bool has_aliases() const { return exposed; }
    bool shared() const { return rows.use_count() > 1; }
    const Rows &read() const {
        static const Rows empty;
        return rows ? *rows : empty;
    }
    Rows &write(bool escape) {
        if (!rows)
            rows = std::make_shared<Rows>();
        else if (rows.use_count() != 1)
            rows = std::make_shared<Rows>(*rows);
        exposed |= escape;
        return *rows;
    }
};

// A single exit or sync aggregate in a retained fork-choice state would
// otherwise copy every validator or balance. Like Prysm's MultiValueBalances,
// share untouched rows across snapshots. Detach only the edited pages.
// Contiguous readers share one materialization per immutable snapshot.
template <class T> class ValidatorRows {
    using Rows = std::vector<T>;
    static constexpr usize width = 256;
    RegistryRows<T> base;
    struct Changes {
        std::vector<std::shared_ptr<Rows>> pages;
        std::once_flag once;
        Rows contiguous;
        explicit Changes(usize count) : pages(count) {}
        explicit Changes(const Changes &from) : pages(from.pages) {}
        void apply(Rows &out) const {
            for (usize i = 0; i < pages.size(); ++i)
                if (const auto &p = pages[i])
                    std::copy(p->begin(), p->end(), out.begin() + i * width);
        }
    };
    std::shared_ptr<Changes> changes;

  public:
    ValidatorRows() = default;
    ValidatorRows(Rows v) : base(std::move(v)) {}
    bool has_aliases() const { return base.has_aliases(); }
    usize size() const { return base.read().size(); }
    std::span<const T> window(usize i) const {
        if (changes) {
            if (const auto &page = changes->pages[i / width])
                return std::span<const T>(*page).subspan(i % width);
            return std::span<const T>(base.read()).subspan(i, std::min(size() - i, width - i % width));
        }
        return std::span<const T>(base.read()).subspan(i);
    }
    const T &lookup(usize i) const {
        if (changes)
            if (const auto &page = changes->pages[i / width])
                return (*page)[i % width];
        return base.read()[i];
    }
    // Epoch rewards need a private working vector, not a second retained
    // contiguous copy of the previous slot's sparse balances.
    Rows snapshot() const {
        auto out = base.read();
        if (changes)
            changes->apply(out);
        return out;
    }
    void packed(std::span<Root> out, usize first) const
        requires std::is_same_v<T, u64>
    {
        // A progressive SSZ page starts at chunk 21, so it can span two
        // storage pages. Clear the final chunk for a partial list tail.
        constexpr usize pack = sizeof(Root) / sizeof(T);
        usize i = first * pack;
        auto remaining = std::min(size() - i, out.size() * pack);
        auto *dest = reinterpret_cast<u8 *>(out.data());
        out.back() = {};
        while (remaining) {
            const auto rows = window(i);
            const auto count = std::min(remaining, rows.size());
            std::memcpy(dest, rows.data(), count * sizeof(T));
            dest += count * sizeof(T);
            i += count;
            remaining -= count;
        }
    }
    const Rows &read() const {
        if (!changes)
            return base.read();
        std::call_once(changes->once, [&] {
            changes->contiguous = snapshot();
        });
        return changes->contiguous;
    }
    Rows &write(bool escape) {
        auto &out = base.write(escape);
        if (changes) {
            changes->apply(out);
            changes.reset();
        }
        return out;
    }
    T &edit(usize i) {
        if (!changes) {
            if (!base.shared() || size() < 2048)
                return base.write(false)[i];
            changes = std::make_shared<Changes>(ceil_div(size(), width));
        } else if (changes.use_count() != 1 || !changes->contiguous.empty())
            changes = std::make_shared<Changes>(*changes);
        auto &page = changes->pages[i / width];
        if (!page) {
            auto source = window(i - i % width);
            page = std::make_shared<Rows>(source.begin(), source.end());
        } else if (page.use_count() != 1)
            page = std::make_shared<Rows>(*page);
        return (*page)[i % width];
    }
};

// Block and state history change consecutive roots, as does RANDAO on
// epoch boundaries. Snapshots share the base vector and hold at most
// one immutable replacement page. Crossing a page boundary or obtaining
// a writable reference detaches the vector.
class HistoryRows {
    static constexpr usize width = std::tuple_size_v<Page>;
    using Rows = std::vector<Root>;
    RegistryRows<Root> base;
    struct Change {
        const usize first, count;
        Page values;
        std::once_flag once;
        Rows contiguous;
        Change(usize start, usize n, const Root *source, usize index, const Root &value)
            : first(start), count(n) {
            std::copy_n(source, n, values.data());
            values[index - first] = value;
        }
        void apply(Rows &target) const { std::copy_n(values.data(), count, target.data() + first); }
    };
    std::shared_ptr<Change> change;

  public:
    HistoryRows() = default;
    HistoryRows(Rows v) : base(std::move(v)) {}
    bool has_aliases() const { return base.has_aliases(); }
    usize size() const { return base.read().size(); }
    Root at(usize i) const {
        if (change && i >= change->first && i - change->first < change->count)
            return change->values[i - change->first];
        return base.read()[i];
    }
    const Rows &read() const {
        if (!change)
            return base.read();
        // Only callers requesting a contiguous view pay for one. Copies
        // sharing a change also share its immutable underlying history.
        std::call_once(change->once, [&] {
            change->contiguous = base.read();
            change->apply(change->contiguous);
        });
        return change->contiguous;
    }
    Rows &write(bool escape) {
        auto &out = base.write(escape);
        if (change) {
            change->apply(out);
            change.reset();
        }
        return out;
    }
    // Copy the input first. It can refer to the replacement being folded
    // into the vector (the epoch reset copies the preceding mix).
    void set(usize i, Root value) {
        const usize first = i - i % width;
        if (base.shared() && (!change || change->first == first)) {
            const auto *source = change ? change->values.data() : base.read().data() + first;
            change = std::make_shared<Change>(first, std::min(width, size() - first), source, i, value);
        } else
            write(false)[i] = value;
    }
    void page(Page &out, usize first, usize len) const {
        std::copy_n(base.read().data() + first, len, out.data());
        if (change) {
            const usize lo = std::max(first, change->first);
            const usize hi = std::min(first + len, change->first + change->count);
            if (lo < hi)
                std::copy_n(change->values.data() + (lo - change->first), hi - lo,
                            out.data() + (lo - first));
        }
    }
    void encode_to(Buffer &out) const {
        const auto start = out.size();
        append(out, {reinterpret_cast<const u8 *>(base.read().data()), size() * sizeof(Root)});
        if (change)
            std::memcpy(out.data() + start + change->first * sizeof(Root), change->values.data(),
                        change->count * sizeof(Root));
    }
};

template <class T, Shape S, bool Track> class Sequence {
    friend struct Codec<Sequence>;
    static constexpr bool shared_numbers =
        Track && std::is_same_v<T, u64> &&
        (S == Shape::AttestingSetIndices || S == Shape::InactivityScores || S == Shape::Slashings);
    static constexpr bool history =
        Track && std::is_same_v<T, Root> && (S == Shape::RandaoMixes || S == Shape::HistoricalRootCount);
    static constexpr bool validators = Track && S == Shape::Registry && std::is_same_v<T, Validator>;
    static constexpr bool balances = Track && S == Shape::Registry && std::is_same_v<T, u64>;
    static constexpr bool paged = validators || balances;
    static constexpr bool shared = history || shared_numbers || paged;
    using Rows = std::conditional_t<history, HistoryRows,
                                    std::conditional_t<paged, ValidatorRows<T>, RegistryRows<T>>>;
    std::conditional_t<shared, Rows, std::vector<T>> data_;
    std::vector<T> &write(bool escape = false) {
        if constexpr (shared)
            return data_.write(escape);
        else
            return data_;
    }
    struct Empty {};
    // Privately owned vectors can have outstanding references too. A
    // conservative copy of the marker is safe until the next replacement.
    struct PrivatePages : Pages {
        bool exposed = false;
    };
    using Cache = std::conditional_t<shared, Pages, PrivatePages>;
    [[no_unique_address]] mutable std::conditional_t<Track, Cache, Empty> pages_;
    bool has_aliases() const
        requires Track
    {
        if constexpr (shared)
            return data_.has_aliases();
        else
            return pages_.exposed;
    }
    static constexpr bool basic = std::is_same_v<T, u64> || std::is_same_v<T, u32> ||
                                  std::is_same_v<T, u16> || std::is_same_v<T, u8>;
    // Transition code holds a reference only for the local mutation.
    // Public edit() must also handle a caller keeping that reference across hashes.
    friend struct Step;
    T &edit_in_step(usize i)
        requires(Track && !history)
    {
        ensure(i < size(), "sequence edit out of range");
        touch(i);
        if constexpr (paged)
            return data_.edit(i);
        return write()[i];
    }
    // Only for a newly constructed vector with no surviving aliases.
    void replace_in_step(std::vector<T> v)
        requires(Track && (!shared || balances))
    {
        pages_.reset();
        if constexpr (balances) {
            Rows fresh;
            fresh.write(false) = std::move(v);
            data_ = std::move(fresh);
        } else {
            data_ = std::move(v);
            pages_.exposed = false;
        }
    }
    void touch(usize i) {
        if constexpr (Track)
            pages_.touch(basic ? i * sizeof(T) / 32 : i);
    }

  public:
    Sequence() = default;
    Sequence(std::vector<T> v) : data_(std::move(v)) {
        if constexpr (Track && !shared)
            pages_.exposed = !data_.empty();
    }
    // Allocate internally so no mutable reference escapes from an imported vector.
    static Sequence zeros(usize n)
        requires(Track && basic)
    {
        Sequence result;
        result.write().resize(n);
        return result;
    }
    const std::vector<T> &items() const {
        if constexpr (shared)
            return data_.read();
        else
            return data_;
    }
    bool operator==(const Sequence &x) const { return items() == x.items(); }
    usize size() const {
        if constexpr (history || paged)
            return data_.size();
        return items().size();
    }
    bool empty() const { return !size(); }
    const T &at(usize i) const {
        ensure(i < size(), "sequence index out of range");
        return items()[i];
    }
    // Sparse reads need no contiguous view. The reference is valid until
    // mutation of the sequence. Use at() for references into items().
    const T &lookup(usize i) const
        requires paged
    {
        ensure(i < size(), "sequence index out of range");
        return data_.lookup(i);
    }
    // A value read needs no contiguous backing. Reference-returning
    // accessors above still agree with data() and the iterator range.
    T value_at(usize i) const
        requires history
    {
        ensure(i < size(), "sequence index out of range");
        return data_.at(i);
    }
    const T &operator[](usize i) const { return at(i); }
    std::vector<T> to_vec() const {
        if constexpr (balances)
            return data_.snapshot();
        return items();
    }
    auto begin() const { return items().begin(); }
    auto end() const { return items().end(); }
    const T *data() const { return items().data(); }
    T &edit(usize i) {
        ensure(i < size(), "sequence edit out of range");
        if constexpr (Track)
            pages_.reset();
        if constexpr (Track && !shared)
            pages_.exposed = true;
        return write(true)[i];
    }
    void set(usize i, const T &val) {
        ensure(i < size(), "sequence edit out of range");
        touch(i);
        if constexpr (history)
            data_.set(i, val);
        else if constexpr (balances)
            data_.edit(i) = T(val);
        else if constexpr (validators)
            // val may refer to an overlay that write() releases.
            write()[i] = T(val);
        else
            write()[i] = val;
    }
    void push_back(T v) {
        touch(size());
        write().push_back(std::move(v));
    }
    T pop() {
        ensure(!empty(), "pop from empty list");
        touch(size() - 1);
        auto &v = write();
        T t = std::move(v.back());
        v.pop_back();
        return t;
    }
    void replace(std::vector<T> v) {
        if constexpr (Track)
            pages_.reset();
        if constexpr (Track && !shared)
            pages_.exposed = !v.empty();
        data_ = std::move(v);
    }
};
template <class T, Shape S> using Seq = Sequence<T, S, false>;
template <class T, Shape S> using Tracked = Sequence<T, S, true>;

template <class T, Shape S, bool Track> struct Codec<Sequence<T, S, Track>> {
    using L = Sequence<T, S, Track>;
    static void init(const Spec &s, L &x) {
        auto b = bounds(S, s);
        if (b.fixed) {
            if constexpr (Track)
                x.pages_.reset();
            x.write().assign(b.limit, zero<T>(s));
        }
    }
    static usize fixed(const Spec &s) {
        auto b = bounds(S, s);
        if (!b.fixed)
            return dynamic;
        usize k = Codec<T>::fixed(s);
        return k == dynamic ? dynamic : k * b.limit;
    }
    // Decode into private rows so no mutable aliases can escape the SSZ reader.
    // Both validator schemas consist entirely of fixed-width plain fields.
    template <class Take>
    static void read_registry(const Spec &s, usize bytes, L &x, Take take)
        requires(Track && S == Shape::Registry && std::is_same_v<T, Validator>)
    {
        const usize width = Codec<T>::fixed(s);
        ensure(width && width != dynamic && bytes % width == 0, "truncated SSZ element");
        const usize n = bytes / width;
        bounds(S, s).check(n);
        L fresh;
        auto &rows = fresh.write();
        // Pending deposits can append validators on the first epoch boundary.
        // Leave up to one batch free to avoid copying the entire registry then.
        constexpr usize batch_size = 4096;
        rows.reserve(n + std::min(batch_size, n / 64));
        while (rows.size() < n) {
            const usize count = std::min(batch_size, n - rows.size());
            View batch = take(count * width);
            ensure(batch.size() == count * width, "truncated validator batch");
            auto get = [&]<class F>(F &field, const char *) {
                static_assert(std::is_base_of_v<Plain<F>, Codec<F>>);
                ensure(batch.size() >= sizeof(F), "truncated validator field");
                Codec<F>::read(s, batch.first(sizeof(F)), field);
                batch = batch.subspan(sizeof(F));
            };
            for (usize i = 0; i < count; ++i)
                T::visit(s, rows.emplace_back(), get);
            ensure(batch.empty(), "wrong checkpoint validator size");
        }
        x = std::move(fresh);
    }
    static void read(const Spec &s, View data, L &x) {
        auto b = bounds(S, s);
        usize k = Codec<T>::fixed(s), n = 0;
        if (k == dynamic) {
            if (!data.empty()) {
                auto first = offset_at(data, 0);
                ensure(first >= 4 && first % 4 == 0 && first <= data.size(), "bad SSZ list head");
                n = first / 4;
            }
        } else {
            ensure(k && data.size() % k == 0, "truncated SSZ element");
            n = data.size() / k;
        }
        b.check(n);
        if constexpr (Track)
            x.pages_.reset();
        if constexpr (L::basic || std::is_same_v<T, Root> || std::is_same_v<T, Pubkey>) {
            auto fill = [&](L &target) {
                auto &rows = target.write();
                rows.resize(n);
                if (n)
                    std::memcpy(rows.data(), data.data(), data.size());
            };
            if constexpr (L::shared) {
                // The input can refer to a materialized view of x. Keep
                // it alive and avoid cloning rows we're about to replace.
                L fresh;
                fill(fresh);
                x = std::move(fresh);
            } else
                fill(x);
        } else {
            auto &rows = x.write();
            rows.resize(n);
            usize pos = 4 * n;
            for (usize i = 0; i < n; ++i) {
                View part;
                if (k == dynamic) {
                    usize end = i + 1 == n ? data.size() : offset_at(data, 4 * (i + 1));
                    ensure(pos <= end && end <= data.size(), "bad SSZ list offsets");
                    part = data.subspan(pos, end - pos);
                    pos = end;
                } else
                    part = data.subspan(i * k, k);
                Codec<T>::read(s, part, rows[i]);
            }
        }
    }
    static void write(const Spec &s, Buffer &out, const L &x) {
        bounds(S, s).check(x.size());
        if constexpr (L::history)
            x.data_.encode_to(out);
        else if constexpr (L::basic || std::is_same_v<T, Root> || std::is_same_v<T, Pubkey>) {
            append(out, {reinterpret_cast<const u8 *>(x.data()), sizeof(T) * x.size()});
        } else {
            usize k = Codec<T>::fixed(s), start = out.size();
            if constexpr (std::is_same_v<T, Validator>) {
                // Keep field order in Validator::visit. The native struct also
                // contains padding and a pointer, neither of which is on the wire.
                // Resize in short runs to keep the just-cleared bytes in cache.
                constexpr usize batch = 8;
                if (!s.has(Fork::Izar) && k != dynamic && x.size() >= 128) {
                    ensure(k && x.size() <= (out.max_size() - start) / k, "oversize validator list");
                    out.reserve(start + k * x.size());
                    for (usize first = 0; first < x.size(); first += batch) {
                        const usize last = std::min(first + batch, x.size());
                        out.resize(start + k * last);
                        auto *dest = out.data() + start + k * first;
                        auto put = [&]<class F>(const F &field, const char *) {
                            static_assert(std::is_base_of_v<Plain<F>, Codec<F>>);
                            std::memcpy(dest, &field, sizeof(F));
                            dest += sizeof(F);
                        };
                        for (usize i = first; i < last; ++i)
                            T::visit(s, x.items()[i], put);
                    }
                    return;
                }
            }
            if (k == dynamic)
                out.resize(start + 4 * x.size());
            else if (out.capacity() < out.size() + k * x.size())
                out.reserve(out.size() + k * x.size());
            for (usize i = 0; i < x.size(); ++i) {
                if (k == dynamic)
                    offset_to(out, start + i * 4, out.size() - start);
                Codec<T>::write(s, out, x.items()[i]);
            }
        }
    }
    static Root root(const Spec &s, const L &x) {
        auto b = bounds(S, s);
        b.check(x.size());
        constexpr usize pack = L::basic ? 32 / sizeof(T) : 1;
        usize n = ceil_div(x.size(), pack);
        auto leaf = [&](usize i) -> Root {
            if constexpr (L::balances) {
                Root out;
                x.data_.packed(std::span(&out, 1), i);
                return out;
            } else if constexpr (L::basic) {
                usize off = i * 32, bytes = x.size() * sizeof(T);
                return chunk(
                    {reinterpret_cast<const u8 *>(x.data()) + off, std::min<usize>(32, bytes - off)});
            } else if constexpr (L::history)
                return x.data_.at(i);
            else if constexpr (L::validators)
                return hash_tree_root(s, x.data_.lookup(i));
            else
                return hash_tree_root(s, x.items()[i]);
        };
        Root r;
        if constexpr (Track) {
            // A caller can retain a reference from edit() or a vector passed
            // by move. Never reuse or propagate a stale page.
            if (x.has_aliases() || x.empty()) {
                r = tree_root(n, ceil_div(b.limit, pack), b.progressive, leaf);
                return b.fixed ? r : pair_hash(r, number_chunk(x.size()));
            }
            auto batch = [&](Page &page, usize first, usize len) {
                if constexpr (L::validators) {
                    const auto rows = x.data_.window(first);
                    if (s.has(Fork::Izar) || rows.size() < len) {
                        for (usize j = 0; j < len; ++j)
                            page[j] = leaf(first + j);
                    } else
                        validator_leaves(rows.first(len), page);
                } else if constexpr (L::history)
                    x.data_.page(page, first, len);
                else if constexpr (L::balances)
                    x.data_.packed(std::span(page).first(len), first);
                else if constexpr (L::basic || std::is_same_v<T, Root>) {
                    page[len - 1] = {};
                    std::memcpy(page.data(), reinterpret_cast<const u8 *>(x.data()) + first * 32,
                                std::min<usize>(len * 32, x.size() * sizeof(T) - first * 32));
                } else
                    for (usize j = 0; j < len; ++j)
                        page[j] = leaf(first + j);
            };
            r = x.pages_.root(s, n, ceil_div(b.limit, pack), b.progressive, leaf, batch);
        } else
            r = tree_root(n, ceil_div(b.limit, pack), b.progressive, leaf);
        return b.fixed ? r : pair_hash(r, number_chunk(x.size()));
    }
};
struct Initializer : Gaps {
    const Spec &s;
    template <class T> void operator()(T &x, const char *) { Codec<T>::init(s, x); }
};
struct Layout : Gaps {
    const Spec &s;
    usize size = 0;
    bool variable = false;
    template <class T> void operator()(const T &, const char *) {
        usize k = Codec<T>::fixed(s);
        variable |= k == dynamic;
        size += k == dynamic ? 4 : k;
    }
};
struct MemoryFields {
    View data;
    usize size() const { return data.size(); }
    template <class T> void read(const Spec &s, usize offset, usize length, T &x) {
        Codec<T>::read(s, data.subspan(offset, length), x);
    }
};
// The same offset checks delimit fields in a contiguous buffer and in a
// sequential checkpoint stream. Only the fixed section must be resident.
template <class Fields> struct Reader : Gaps {
    const Spec &s;
    View data;
    Fields fields;
    usize pos = 0, head = 0, tail = 0;
    void *deferred = nullptr;
    void (*read_field)(const Spec &, Fields &, usize, usize, void *) = nullptr;
    void flush(usize next) {
        ensure(next >= tail && next <= fields.size(), "bad SSZ container offsets");
        if (deferred)
            read_field(s, fields, tail, next - tail, deferred);
        else
            ensure(next == head, "noncanonical SSZ head");
        tail = next;
    }
    template <class T> void operator()(T &x, const char *) {
        auto k = Codec<T>::fixed(s);
        if (k == dynamic) {
            flush(offset_at(data, pos));
            pos += 4;
            deferred = &x;
            read_field = [](const Spec &spec, Fields &source, usize offset, usize length, void *p) {
                source.read(spec, offset, length, *static_cast<T *>(p));
            };
        } else {
            ensure(k <= data.size() - pos, "missing SSZ field");
            Codec<T>::read(s, data.subspan(pos, k), x);
            pos += k;
        }
    }
};
struct Writer : Gaps {
    const Spec &s;
    Buffer &data;
    usize start;
    bool tail;
    usize pos = 0;
    template <class T> void operator()(const T &x, const char *) {
        auto k = Codec<T>::fixed(s);
        if (k == dynamic) {
            if (tail) {
                offset_to(data, start + pos, data.size() - start);
                Codec<T>::write(s, data, x);
            } else
                data.resize(data.size() + 4);
            pos += 4;
        } else {
            if (!tail)
                Codec<T>::write(s, data, x);
            pos += k;
        }
    }
};
struct Leaves {
    const Spec &s;
    std::array<Root, 64> roots;
    Root active{};
    usize n = 0;
    void gap() {
        ensure(n < roots.size(), "SSZ field count");
        roots[n++] = {};
    }
    template <class T> void operator()(const T &x, const char *) {
        ensure(n < roots.size(), "SSZ field count");
        set_bit(active, n, true);
        roots[n++] = hash_tree_root(s, x);
    }
    explicit Leaves(const Spec &spec) : s(spec) {}
};
template <class T> struct Codec {
    static void init(const Spec &s, T &v) {
        Initializer f{{}, s};
        T::visit(s, v, f);
    }
    static Layout layout(const Spec &s, const T &v) {
        Layout f{{}, s};
        T::visit(s, v, f);
        return f;
    }
    static usize fixed(const Spec &s) {
        auto f = layout(s, T{});
        return f.variable ? dynamic : f.size;
    }
    static void read(const Spec &s, View data, T &x) {
        auto l = layout(s, x);
        ensure(data.size() >= l.size, "truncated SSZ container");
        Reader<MemoryFields> r{{}, s, data, {data}, 0, l.size, l.size};
        T::visit(s, x, r);
        r.flush(data.size());
    }
    static void write(const Spec &s, Buffer &b, const T &x) {
        // The layout pass already knows the complete size of fixed-width
        // containers. Reserve only for a fresh encoding. List writers append
        // many items and must retain the buffer's geometric growth.
        const auto shape = layout(s, x);
        if (b.empty() && !shape.variable)
            b.reserve(shape.size);
        Writer w{{}, s, b, b.size(), false};
        T::visit(s, x, w);
        if (shape.variable) {
            w.tail = true;
            w.pos = 0;
            T::visit(s, x, w);
        }
    }
    static Root root(const Spec &s, const T &x) {
        Leaves f(s);
        T::visit(s, x, f);
        bool progressive =
            std::is_same_v<T, Validator> ? s.has(Fork::Izar) : T::progressive && s.has(Fork::Gloas);
        auto r = merkleize({f.roots.data(), f.n}, f.n, progressive);
        return progressive ? pair_hash(r, f.active) : r;
    }
};
} // namespace cl
