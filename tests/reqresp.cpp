// SPDX-License-Identifier: GPL-3.0-only
#include "cl/reqresp.hpp"
#include "cl/multistream.hpp"
#include "cl/light.hpp"
#include "../src/local_stream.hpp"
#include <charconv>
#include <iostream>
#include <cctype>

using namespace cl;
using namespace cl::rpc;
using enum Protocol;
namespace {
usize rejected = 0, successes = 0;
template <class F> void reject(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        ++rejected;
        return;
    }
    throw Invalid("expected invalid Req/Resp message");
}
void checksums() {
    Buffer sample(131080);
    for (usize i = 0; i < sample.size(); ++i)
        sample[i] = u8(137 * i + i / 13);
    for (usize offset = 0; offset < 8; ++offset) {
        for (usize n :
             {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 127, 128, 255, 256, 65535, 65536, 65537, 131072}) {
            auto part = View(sample).subspan(offset, n);
            u32 crc = UINT32_MAX;
            for (auto b : part) {
                crc ^= b;
                for (int bit = 0; bit < 8; ++bit)
                    crc = (crc >> 1) ^ ((crc & 1) ? 0x82f63b78u : 0u);
            }
            ensure(wire::checksum(part) == std::rotr(~crc, 15) + 0xa282ead8u, "wrong CRC32C");
            Buffer response{7, 6, 5};
            wire::append_message(response, part, n);
            auto msg = View(response).subspan(3);
            ensure(response[0] == 7 && response[1] == 6 && response[2] == 5 &&
                       std::ranges::equal(msg, wire::message(part, n)) &&
                       std::ranges::equal(wire::request(msg, n, n), part),
                   "bad prefixed message");
        }
    }
}
void negotiation() {
    struct Stream {
        mutable View input;
        mutable Buffer output{};
        void read_exact(std::span<u8> dest) const {
            ensure(input.size() >= dest.size(), "missing test bytes");
            std::copy_n(input.begin(), dest.size(), dest.begin());
            input = input.subspan(dest.size());
        }
        void write(View bytes) const { append(output, bytes); }
    };
    auto tokens = [](std::initializer_list<std::string_view> list) {
        Buffer bytes;
        for (auto token : list)
            multistream::append_token(bytes, token);
        return bytes;
    };
    using multistream::version;
    for (usize i = 0; i <= usize(LightOptimistic); ++i) {
        auto method = Protocol(i);
        auto data = tokens({version, id(method)});
        auto input = data;
        input.push_back(9);
        Stream dialer{input}, listener{input};
        std::array methods{method};
        ensure(multistream::select(dialer, methods) == method &&
                   multistream::negotiate(listener, methods) == method && listener.output == data &&
                   dialer.output == data && listener.input.size() == 1 && dialer.input.size() == 1,
               "multistream boundary mismatch");
    }
    std::array offers{StatusV2, StatusV1};
    const auto ok = tokens({version, "na", id(StatusV1)});
    Stream fallback{ok};
    ensure(multistream::select(fallback, offers) == StatusV1 &&
               fallback.output == tokens({version, id(StatusV2), id(StatusV1)}),
           "multistream fallback");
    const auto long_token = std::string(multistream::token_limit - 1, 'x');
    auto frame = tokens({long_token});
    ensure(multistream::read_token(Stream{frame}) == long_token, "long multistream token");
    reject([&] { tokens({long_token + "x"}); });
    for (const auto &bad :
         {tokens({"no", id(StatusV2)}), tokens({version, id(StatusV1)}), tokens({version, "na", "na"}),
          tokens({version}), Buffer{128, 0}, Buffer{1, 10}, Buffer{129, 8}, Buffer{2, 88, 89}}) {
        reject([&] { multistream::select(Stream{bad}, offers); });
    }
    std::cout << "Multistream 23 protocols and fallback passed\n";
}
Spec schedule() {
    Spec s(true, Fork::Izar);
    for (auto f : FORKS)
        s.epochs[usize(f)] = usize(f) * 2;
    s.blob_schedule = {{13, 12}};
    return s;
}
void stream_bounds(const Spec &s) {
    struct Reader {
        mutable View input;
        void read_exact(std::span<u8> dest) const {
            if (dest.size() > input.size())
                throw std::runtime_error("read Snappy body after invalid header");
            std::copy_n(input.begin(), dest.size(), dest.begin());
            input = input.subspan(dest.size());
        }
        usize read(std::span<u8> dest) const {
            if (input.empty())
                return 0;
            read_exact(dest);
            return dest.size();
        }
    };
    const Root genesis{0x72};
    auto digest = [&](Fork f) { return fork_digest(s, s.start_of(f), genesis); };
    auto header = [](View context, u64 size, u8 code = 0) {
        Buffer out{code};
        append(out, context);
        while (size >= 128) {
            out.push_back(u8(size | 128));
            size >>= 7;
        }
        out.push_back(u8(size));
        return out;
    };
    auto early = [&](Protocol p, Buffer prefix, std::string_view reason = "invalid payload length",
                     Buffer first = {}) {
        auto expected = first.empty() ? 0u : 1u;
        append(first, prefix);
        Reader reader{first};
        usize delivered = 0;
        try {
            stream_detail::read_responses(reader, p, s, genesis, [&](View) { ++delivered; });
        } catch (const Invalid &error) {
            ensure(reason == error.what() && reader.input.empty() && delivered == expected,
                   "wrong early response rejection");
            ++rejected;
            return;
        }
        throw Invalid("invalid stream header accepted");
    };
    auto chunk = [&](View context, usize size, u8 code = 0) {
        auto out = header(context, size, code);
        append(out, wire::frame(Buffer(size)));
        return out;
    };
    // This reader only frames the payload. The typed codec separately
    // validates its contents, request association, order and cardinality.
    auto accepted = [&](Protocol p, std::initializer_list<Buffer> frames) {
        Buffer input;
        for (const auto &frame : frames)
            append(input, frame);
        auto next = frames.begin();
        stream_detail::read_responses(Reader{input}, p, s, genesis, [&](View raw) {
            ensure(next != frames.end() && std::ranges::equal(raw, *next++), "wrong response frame");
        });
        ensure(next == frames.end(), "missing response frame");
    };
    early(StatusV1, header({}, 85), "wrong status length");
    early(StatusV2, header({}, 91), "wrong status length");
    early(Ping, header({}, 7));
    early(MetadataV4, header({}, 25));
    early(BlocksByRange, header({}, 257, 2), "response exceeds payload limit");
    early(BlocksByRange, header(digest(Fork::Deneb), s.max_payload_size + 1),
          "response exceeds payload limit");
    accepted(StatusV2, {chunk({}, 92)});
    accepted(BlocksByRange, {chunk({}, 256, 2)});
    accepted(BlocksByRange, {chunk({}, 0, 2)});
    auto phase0 = s.at(Fork::Phase0);
    const auto minimum = encode(phase0, zero<SignedBeaconBlock>(phase0)).size();
    early(BlocksByRangeV1, header({}, minimum - 1));
    accepted(BlocksByRootV1, {chunk({}, minimum)});
    auto deneb = s.at(Fork::Deneb);
    const auto blob = encode(deneb, zero<BlobSidecar>(deneb)).size();
    early(BlobsByRoot, header(digest(Fork::Deneb), blob + 1));
    early(BlobsByRoot, header(digest(Fork::Fulu), blob), "wrong blob context");
    early(BlobsByRoot, header(fork_digest(s, s.start_of(Fork::Deneb), {}), blob),
          "unrecognized fork digest");
    auto gloas = s.at(Fork::Gloas);
    const auto column = encode(gloas, zero<DataColumnSidecar>(gloas)).size();
    early(ColumnsByRange, header(digest(Fork::Gloas), column - 1));
    early(PayloadsByRoot, header(digest(Fork::Fulu), 100), "wrong payload context");
    const auto lo = encode(deneb, zero<LightClientOptimisticUpdate>(deneb)).size();
    const auto hi = lo + deneb.max_extra_data_bytes;
    auto first = chunk(digest(Fork::Deneb), lo);
    early(LightOptimistic, header(digest(Fork::Deneb), hi + 1));
    early(LightOptimistic, header(digest(Fork::Izar), lo), "wrong light context", first);
    accepted(LightOptimistic, {first, chunk(digest(Fork::Deneb), hi)});
}
void exchange(const Spec &s, Request q, std::initializer_list<Chunk> chunks) {
    auto data = q.write(s);
    auto parsed = Request::read(s, q.method, data);
    ensure(parsed.write(s) == data && parsed.limit(s) == q.limit(s), "request round trip");
    Response out(s, {}, parsed), in(s, {}, q);
    Buffer stream;
    for (auto &c : chunks)
        append(stream, out.write(c));
    out.finish();
    View cursor = stream;
    Response repeat(s, {}, parsed);
    usize remaining = 64u << 20;
    for (auto &expected : chunks) {
        const auto before = cursor;
        const auto available = remaining;
        Buffer saved{0x55};
        auto got = in.read(cursor, {.remaining = &remaining, .ssz = &saved});
        if (std::holds_alternative<Error>(got))
            ensure(remaining == available && saved == Buffer{0x55},
                   "peer error charged budget or overwrote a saved payload");
        else {
            const auto chunk = before.first(before.size() - cursor.size());
            const auto body = chunk.subspan(has_context(q.method) ? 5 : 1);
            ensure(wire::request(body, 0, s.max_payload_size) == saved, "wrong saved SSZ");
            ensure(remaining == available - saved.size(), "wrong charge for saved SSZ");
        }
        ensure(got.index() == expected.index() &&
                   std::ranges::equal(repeat.write(got), before.first(before.size() - cursor.size())),
               "chunk round trip");
    }
    ensure(cursor.empty(), "trailing response bytes");
    in.finish();
    ++successes;
}
void requests(const Spec &s) {
    wire::Status status{};
    status.fork_digest = fork_digest(s, 13, {});
    status.finalized_epoch = 5;
    status.head_slot = 90;
    reject([&] { check_peer(s, {}, 13, status); });
    status.finalized_root = Root{2};
    check_peer(s, {}, 13, status, status.finalized_root);
    auto recent = status;
    recent.finalized_epoch = 11;
    check_peer(s, {}, 13, recent);
    recent.finalized_epoch = 12;
    reject([&] { check_peer(s, {}, 13, recent); });
    reject([&] { check_peer(s, {}, 12, status); });
    reject([&] { check_peer(s, {}, 13, status, Root{1}); });
    wire::Metadata m{};
    m.attnets[0] = 1;
    m.custody_group_count = s.custody_requirement;
    for (auto method : {StatusV1, StatusV2}) {
        if (method == StatusV2)
            status.earliest_available_slot = 0;
        exchange(s, {method, status}, {status});
    }
    reject([&] { Request{StatusV1, status}.write(s); });
    for (auto method : {MetadataV1, MetadataV2, MetadataV3, MetadataV4}) {
        exchange(s, {method}, {m});
        reject([&] { Request::read(s, method, Bytes<1>{0}); });
    }
    exchange(s, {Goodbye, u64(3)}, {u64(1)});
    exchange(s, {Ping, u64(1)}, {u64(2)});
    Request ping{Ping, u64(1)};
    reject([&] { Response(s, {}, ping).finish(); });
    reject([&] { Response(s, {}, ping).write(Error{3, {}}); });
    reject([&] { Response(s, {}, ping).write(Error{2, Buffer(257)}); });
    auto ping_data = ping.write(s);
    ping_data.push_back(0);
    reject([&] { Request::read(s, Ping, ping_data); });
    reject([&] { Request{BlocksByRange, wire::BlocksByRange{0, 129, 1}}.write(s); });
    reject([&] { Request{BlocksByRange, wire::BlocksByRange{0, 1, 2}}.write(s); });
    reject([&] { Request{BlocksByHead, Head{{}, 0}}.write(s); });
    reject([&] { Request{BlocksByRoot, Roots(129)}.write(s); });
    reject([&] { Request{BlobsByRoot, Blobs{{{}, s.max_blobs_per_block_electra}}}.write(s); });
    reject([&] { Request{ColumnsByRange, ColumnRange{{0, 1}, {s.number_of_columns}}}.write(s); });
    reject([&] { Request{PayloadsByRange, Range{UINT64_MAX, 2}}.write(s); });
    reject([&] { Request{PayloadsByRoot, Roots(129)}.write(s); });
    ensure(Request{LightUpdates, Range{0, 256}}.limit(s) == 128, "light update cap");
    for (unsigned i = 0; i <= unsigned(LightOptimistic); ++i)
        ensure(protocol(id(Protocol(i))) == Protocol(i), "protocol ID");
    reject([] { protocol("/eth2/beacon_chain/req/status/2/ssz"); });
    reject([] { protocol("/eth2/beacon_chain/req/ping/1/ssz_snappy/"); });
}
SignedBeaconBlock block(const Spec &s, u64 slot, Root parent = {}) {
    auto b = zero<SignedBeaconBlock>(s.at(s.fork_at(slot / s.slots_per_epoch)));
    b.message.slot = slot;
    b.message.parent_root = parent;
    return b;
}
Root root(const Spec &s, const SignedBeaconBlock &b) {
    return hash_tree_root(s.at(s.fork_at(b.message.slot / s.slots_per_epoch)), b.message);
}
void range_tests(const Spec &s) {
    auto b = block(s, 3);
    auto a = block(s, 16, root(s, b));
    auto f = block(s, 100, root(s, a));
    Request query{BlocksByRange, wire::BlocksByRange{3, 98, 1}};
    exchange(s, query, {b, a, f});
    exchange(s, query, {});
    exchange(s, query, {b, Error{3, {}}});
    exchange(s, {BlocksByRoot, Roots{root(s, b), root(s, f)}}, {f, b});
    exchange(s, {BlocksByHead, Head{root(s, f), 3}}, {f, a, b});
    exchange(s, {BlocksByRangeV1, wire::BlocksByRange{0, 4, 1}}, {b});
    exchange(s, {BlocksByRootV1, Roots{root(s, b)}}, {b});
    exchange(s, {BlocksByRoot, Roots{}}, {});
    reject([&] { exchange(s, query, {a, b}); });
    reject([&] { exchange(s, query, {b, f}); });
    reject([&] { exchange(s, query, {block(s, 101)}); });
    reject([&] { exchange(s, {BlocksByHead, Head{root(s, f), 3}}, {f, b}); });
    reject([&] { exchange(s, {BlocksByRoot, Roots{root(s, a)}}, {b}); });
    reject([&] { exchange(s, {BlocksByRoot, Roots{root(s, b), root(s, a)}}, {b, b}); });
    reject([&] { exchange(s, {BlocksByRangeV1, wire::BlocksByRange{16, 1, 1}}, {a}); });
    auto raw = Response(s, {}, query).write(f);
    {
        // Bound the uncompressed bytes across streams. A failed attempt
        // consumes neither the frame nor any of the caller's budget.
        const auto size = encode(s.at(s.fork_at(f.message.slot / s.slots_per_epoch)), f).size();
        usize left = size - 1;
        Response peer(s, {}, query);
        View frame = raw;
        reject([&] { peer.read(frame, {.remaining = &left}); });
        ensure(frame.size() == raw.size() && left == size - 1, "charged rejected payload");
        left = size;
        peer.read(frame, {.remaining = &left});
        ensure(!left && frame.empty(), "wrong uncompressed response size");
        peer.finish();
        frame = raw;
        reject([&] { Response(s, {}, query).read(frame, {.remaining = &left}); });
    }
    auto other = fork_digest(s, 13, {});
    std::copy(other.begin(), other.end(), raw.begin() + 1);
    View v = raw;
    Response in(s, {}, query);
    usize budget = 64u << 20;
    Buffer saved{0x55};
    reject([&] { in.read(v, {.remaining = &budget, .ssz = &saved}); });
    ensure(v.size() == raw.size() && budget == (64u << 20) && saved == Buffer{0x55},
           "failed chunk consumed input, charged budget or published SSZ");
    auto err = Response(s, {}, query).write(Error{128, {}});
    append(err, raw);
    v = err;
    reject([&] { in.read(v); });
    for (auto fork : FORKS) {
        auto x = block(s, s.start_of(fork) * s.slots_per_epoch);
        exchange(s, {BlocksByRoot, Roots{root(s, x)}}, {x});
        if (fork >= Fork::Gloas) {
            auto e = zero<SignedExecutionPayloadEnvelope>(s.at(fork));
            e.message.payload.slot_number = x.message.slot;
            e.message.beacon_block_root = root(s, x);
            exchange(s, {PayloadsByRange, Range{x.message.slot, 1}}, {e});
            exchange(s, {PayloadsByRoot, Roots{root(s, x)}}, {e});
            reject([&] { exchange(s, {PayloadsByRoot, Roots{Root{9}}}, {e}); });
        }
    }
}
std::vector<BlobSidecar> blob_set(const Spec &s, u64 slot, Root parent, usize count) {
    const auto d = s.at(s.fork_at(slot / s.slots_per_epoch));
    auto b = zero<BeaconBlockBody>(d);
    for (usize i = 0; i < count; ++i)
        b.blob_kzg_commitments.push_back(Pubkey{u8(i + 1)});
    auto body = hash_tree_root(d, b);
    std::vector<BlobSidecar> blobs;
    for (usize index = 0; index < count; ++index) {
        auto &x = blobs.emplace_back(zero<BlobSidecar>(d));
        x.index = index;
        x.kzg_commitment = b.blob_kzg_commitments.at(index);
        x.signed_block_header.message.slot = slot;
        x.signed_block_header.message.parent_root = parent;
        x.signed_block_header.message.body_root = body;
        x.kzg_commitment_inclusion_proof.replace(commitments_proof(d, b, index).branch);
    }
    return blobs;
}
template <class T> void adjacent(const Spec &s, Request query, const T &first) {
    auto linked = first;
    auto &header = linked.signed_block_header.message;
    ++header.slot;
    header.parent_root = hash_tree_root(s, first.signed_block_header.message);
    exchange(s, query, {first, linked});
    auto other = linked;
    other.signed_block_header.message.parent_root[0] ^= 1;
    Response writer(s, {}, query), reader(s, {}, query);
    auto start = writer.write(first);
    View in = start;
    reader.read(in);
    // Valid proof for an unrelated fork, encoded as the first response
    // of a fresh stream so it reaches the receiver's ancestry check.
    auto bad = Response(s, {}, query).write(other);
    in = bad;
    usize budget = s.max_payload_size;
    Buffer saved{0xff};
    reject([&] { reader.read(in, {.remaining = &budget, .ssz = &saved}); });
    reject([&] { writer.write(other); });
    ensure(in.size() == bad.size() && budget == s.max_payload_size && saved == Buffer{0xff},
           "disconnected sidecar committed");
    auto good = writer.write(linked);
    in = good;
    reader.read(in);
    reader.finish();
    writer.finish();
    // Independent by-root lookups permit these two unrelated headers.
    auto other_root = hash_tree_root(s, other.signed_block_header.message);
    if constexpr (std::is_same_v<T, BlobSidecar>) {
        Blobs ids{{header.parent_root, first.index}, {other_root, other.index}};
        exchange(s, {BlobsByRoot, ids}, {first, other});
    } else {
        DataColumnsByRootIdentifier a{}, b{};
        a.block_root = header.parent_root;
        b.block_root = other_root;
        a.columns.replace({first.index});
        b.columns.replace({other.index});
        exchange(s, {ColumnsByRoot, Columns{a, b}}, {first, other});
        b.block_root = Root{3};
        reject([&] { exchange(s, {ColumnsByRoot, Columns{a, b}}, {first, other}); });
    }
    // A gap can contain an intervening block with no blobs.
    ++other.signed_block_header.message.slot;
    exchange(s, query, {first, other});
}
DataColumnSidecar fulu_column(const Spec &s, u64 slot, u64 index) {
    auto body = zero<BeaconBlockBody>(s);
    body.blob_kzg_commitments.push_back(Pubkey{1});
    auto column = zero<DataColumnSidecar>(s);
    column.index = index;
    column.kzg_commitments = body.blob_kzg_commitments;
    column.kzg_proofs.push_back(Pubkey{2});
    column.column.push_back(zero<Cell>(s));
    column.signed_block_header.message.slot = slot;
    column.signed_block_header.message.body_root = hash_tree_root(s, body);
    column.kzg_commitments_inclusion_proof.replace(commitments_proof(s, body, {}).branch);
    return column;
}
void data_tests(const Spec &s) {
    auto d = s.at(Fork::Deneb);
    auto blobs = blob_set(s, 64, {}, 2);
    auto first = blobs.front(), next = blobs.back();
    auto h = hash_tree_root(d, first.signed_block_header.message);
    exchange(s, {BlobsByRange, Range{64, 2}}, {first, next});
    exchange(s, {BlobsByRoot, Blobs{{h, 1}, {h, 0}}}, {next, first});
    reject([&] { exchange(s, {BlobsByRange, Range{64, 1}}, {next}); });
    next.kzg_commitment[0] ^= 1;
    reject([&] { exchange(s, {BlobsByRoot, Blobs{{h, 1}}}, {next}); });
    // Consecutive slots at the Electra fork and a Fulu blob parameter change.
    adjacent(s, {BlobsByRange, Range{79, 3}}, blob_set(s, 79, {}, 1).front());
    adjacent(s, {ColumnsByRange, ColumnRange{{103, 3}, {0}}}, fulu_column(s.at(Fork::Fulu), 103, 0));
    auto c = zero<DataColumnSidecar>(s.at(Fork::Gloas));
    c.slot = 112;
    c.index = 3;
    c.beacon_block_root = Root{1};
    c.column.push_back(zero<Cell>(s));
    c.kzg_proofs.push_back(Pubkey{2});
    auto second = c;
    second.index = 7;
    Request range{ColumnsByRange, ColumnRange{{110, 4}, {7, 3}}};
    exchange(s, range, {c, second});
    // Gloas columns carry a root and slot but no parent header.
    auto next_slot = c;
    ++next_slot.slot;
    next_slot.beacon_block_root = Root{2};
    exchange(s, range, {c, second, next_slot});
    reject([&] { exchange(s, range, {second, c}); });
    DataColumnsByRootIdentifier row{};
    row.block_root = Root{1};
    row.columns.replace({3, 7});
    auto other = row;
    other.block_root = Root{2};
    Request ids{ColumnsByRoot, Columns{row, other}};
    exchange(s, ids, {second, c});
    auto data = wire::request(ids.write(s), 0, 1024);
    offset_to(data, 4, 7);
    reject([&] { Request::read(s, ColumnsByRoot, wire::message(data, 1024)); });
    c.index = 8;
    reject([&] { exchange(s, ids, {c}); });
}
void light_tests(const Spec &s) {
    auto l = s.at(Fork::Altair);
    auto b = zero<LightClientBootstrap>(l);
    b.header.beacon.slot = 16;
    exchange(s, {LightBootstrap, hash_tree_root(l, b.header.beacon)}, {b});
    reject([&] { exchange(s, {LightBootstrap, Root{}}, {b}); });
    auto finality = zero<LightClientFinalityUpdate>(l);
    finality.attested_header.beacon.slot = 20;
    finality.signature_slot = 21;
    exchange(s, {LightFinality}, {finality});
    auto opt = zero<LightClientOptimisticUpdate>(l);
    opt.attested_header.beacon.slot = 31;
    opt.signature_slot = 32;
    exchange(s, {LightOptimistic}, {opt});
    auto u = zero<LightClientUpdate>(s.at(Fork::Bellatrix));
    u.attested_header.beacon.slot = 32;
    u.signature_slot = 33;
    auto v = zero<LightClientUpdate>(s.at(Fork::Deneb));
    v.attested_header.beacon.slot = 64;
    v.signature_slot = 65;
    Request periods{LightUpdates, Range{0, 4}};
    exchange(s, periods, {u, v});
    reject([&] { exchange(s, periods, {v, u}); });
    reject([&] { exchange(s, periods, {u, u}); });
}
void external(const fs::path &dir) {
    // Decode actual captured peer messages from eth-cl-rattle's compatibility tests.
    auto file = text(dir / "rattle/crates/reqresp/tests/messages.rs");
    auto extract = [&](std::string_view section, std::string_view prefix) {
        auto pos = file.find(section);
        ensure(pos != file.npos, "missing fixture test");
        pos = file.find(prefix, pos);
        ensure(pos != file.npos, "missing hex fixture");
        auto start = file.find('"', pos), end = file.find('"', start + 1);
        ensure(start != file.npos && end != file.npos, "invalid hex fixture");
        auto str = file.substr(start + 1, end - start - 1);
        std::erase_if(str, [](unsigned char ch) { return std::isspace(ch); });
        return unhex(str);
    };
    Spec s;
    auto raw = extract("fn lighthouse_status()", "let bytes =");
    Response status(s, {}, Request{StatusV1, wire::Status{}});
    View bytes = raw;
    auto peer = std::get<wire::Status>(status.read(bytes));
    ensure(bytes.empty() && hex(peer.fork_digest) == "0x9925efd6" && !peer.finalized_epoch,
           "Lighthouse status");
    status.finish();
    auto example = [&](std::string_view name) { return extract("fn lodestar_messages()", name); };
    auto ping = example("let ping =");
    ensure(Request::read(s, Ping, ping).write(s) == ping, "Lodestar ping");
    auto metadata = example("let metadata =");
    bytes = metadata;
    Response m(s, {}, {MetadataV2});
    ensure(std::get<wire::Metadata>(m.read(bytes)).seq_number == 8 && bytes.empty(),
           "Lodestar metadata");
    auto err = example("let error =");
    bytes = err;
    Response e(s, {}, {BlocksByRoot, Roots{{}}});
    ensure(std::get<Error>(e.read(bytes)).code == 2 && bytes.empty(), "Lodestar error");
    for (auto [kind, slot] : {std::pair{"let phase0 =", 9u}, {"let altair =", 90009u}}) {
        auto digest = fork_digest(s, slot / s.slots_per_epoch, {});
        Buffer b{0};
        append(b, digest);
        append(b, example(kind));
        bytes = b;
        Response r(s, {}, {BlocksByRange, wire::BlocksByRange{slot, 1, 1}});
        // Lodestar's Altair test uses an earlier fork epoch than mainnet.
        if (slot == 90009) {
            s.epochs[usize(Fork::Altair)] = 1;
            auto d = fork_digest(s, 1, {});
            std::copy(d.begin(), d.end(), b.begin() + 1);
            r = Response(s, {}, {BlocksByRange, wire::BlocksByRange{slot, 1, 1}});
        }
        ensure(std::get<SignedBeaconBlock>(r.read(bytes)).message.proposer_index == 9 && bytes.empty(),
               "Lodestar block");
    }
    std::cout << "Lighthouse and Lodestar peer messages passed\n";
}
#include "reqresp_clients.inc"
} // namespace
int main(int argc, char **argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--upstream-files") {
            upstream::print_files();
            return 0;
        }
        auto s = schedule();
        checksums();
        negotiation();
        stream_bounds(s);
        requests(s);
        range_tests(s);
        data_tests(s);
        light_tests(s);
        if (argc == 3 && std::string_view(argv[1]) == "--upstream")
            upstream::run(argv[2]);
        else if (argc == 2 && !std::string_view(argv[1]).starts_with("--"))
            external(argv[1]);
        else
            ensure(argc == 1, "usage: reqresp [REFS | --upstream REFS | --upstream-files]");
        std::cout << "Req/Resp " << successes << " exchanges, " << rejected
                  << " rejections, 23 protocols\n";
    } catch (const std::exception &e) {
        std::cerr << "Req/Resp " << successes << " exchanges, " << rejected << " rejections, failed "
                  << e.what() << "\n";
        return 1;
    }
}
