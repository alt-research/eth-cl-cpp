// SPDX-License-Identifier: GPL-3.0-only
// Read pinned test data, never execute code from the client checkouts.
namespace upstream {
using Text = std::string_view;
using Numbers = std::vector<u64>;
struct Pin {
    Text relative, hash;
    std::string read(const fs::path &dir) const {
        auto path = dir / relative;
        auto bytes = read_file(path);
        if (sha256(bytes) != chunk(unhex(hash)))
            throw Invalid("changed Req/Resp fixture " + path.string());
        return {bytes.begin(), bytes.end()};
    }
};
constexpr Pin lodestar_pin{"lodestar/packages/beacon-node/test/unit/network/reqresp/"
                           "collectSequentialBlocksInRange.test.ts",
                           "f09d63b46230cbd3993076e20fd30f108cbbac8767424c0787bf9221170bf92c"};
constexpr Pin teku_envelopes_pin{
    "teku/networking/eth2/src/test/java/tech/pegasys/teku/networking/eth2/rpc/beaconchain/methods/"
    "ExecutionPayloadEnvelopesByRangeListenerValidatingProxyTest.java",
    "09a1f038f01d4532a7e07af4f6fb9cb1e8699ab4a9ef9e6e8757227955be2897"};
constexpr Pin teku_blobs_pin{
    "teku/networking/eth2/src/test/java/tech/pegasys/teku/networking/eth2/rpc/beaconchain/methods/"
    "BlobSidecarsByRangeListenerValidatingProxyTest.java",
    "40a90a5a848ed1eeb286ee59c386f6b9e410ca7dd9f5cb62d8e1a5eaf1c291b4"};
constexpr Pin prysm_pin{"prysm/beacon-chain/sync/rpc_send_request_test.go",
                        "a40bdf07438a67353a609adfb051341b7be3abd38e8fd12cdd50a92f8e8c5349"};
constexpr Pin lighthouse_pin{"lighthouse/beacon_node/lighthouse_network/src/rpc/codec.rs",
                             "e6b1bd3cd18e9c42c6c51492c15f2e54ec907c9359a011bc7cdd4a24cd4a625e"};

void print_files() {
    for (auto fixture : {lodestar_pin, teku_envelopes_pin, teku_blobs_pin, prysm_pin, lighthouse_pin})
        std::cout << fixture.relative << '\n';
}

Text after(Text text, Text marker) {
    auto at = text.find(marker);
    if (at == Text::npos)
        throw Invalid("missing fixture field " + std::string(marker));
    return text.substr(at + marker.size());
}
Text between(Text text, Text first, Text last) {
    auto rest = after(text, first);
    auto at = rest.find(last);
    ensure(at != Text::npos, "truncated Req/Resp fixture");
    return rest.substr(0, at);
}
std::vector<Text> fields(Text text, Text first, Text last, usize expected) {
    std::vector<Text> result;
    while (text.find(first) != Text::npos) {
        auto value = between(text, first, last);
        result.push_back(value);
        text = after(after(text, first), last);
    }
    ensure(result.size() == expected, "unexpected upstream case count");
    return result;
}
u64 number(Text text, Text key) {
    auto tail = after(text, key);
    auto at = tail.find_first_not_of(" \t");
    ensure(at != Text::npos, "missing fixture number");
    u64 result = 0;
    auto parsed = std::from_chars(tail.data() + at, tail.data() + tail.size(), result);
    ensure(parsed.ec == std::errc{}, "invalid fixture number");
    return result;
}
Numbers numbers(Text list) {
    Numbers result;
    while (!list.empty()) {
        result.push_back(number(list, ""));
        auto comma = list.find(',');
        if (comma == Text::npos)
            break;
        list.remove_prefix(comma + 1);
    }
    return result;
}
Spec fixed(Fork fork, bool minimal = false) {
    Spec s(minimal, fork);
    for (auto f : FORKS)
        s.epochs[usize(f)] = f <= fork ? 0 : FAR_FUTURE;
    s.blob_schedule.clear();
    return s;
}

struct Suite {
    usize passed = 0, denied = 0;
    // Construct each incoming chunk independently of the response writer.
    // Every accepted prefix, and the exact first failing position, must
    // agree in both directions. Each source here uses a single fork.
    template <class T>
    void sequence(const Spec &s, Request q, const std::vector<T> &items, Text reason = {},
                  usize fail_at = 0) {
        auto request = Request::read(s, q.method, q.write(s));
        Response writer(s, {}, request), reader(s, {}, q);
        for (usize i = 0; i < items.size(); ++i) {
            const auto &value = items[i];
            Buffer raw{0};
            if (has_context(q.method))
                append(raw, fork_digest(s, 0, {}));
            auto bytes = encode(s, value);
            wire::append_message(raw, bytes, s.max_payload_size);
            auto write = [&] { ensure(writer.write(value) == raw, "wrong upstream response bytes"); };
            View cursor = raw;
            auto read = [&] {
                auto decoded = reader.read(cursor);
                ensure(cursor.empty() && std::get<T>(decoded) == value, "wrong upstream response");
            };
            if (i == fail_at && !reason.empty()) {
                auto expect_error = [&](auto op) {
                    try {
                        op();
                    } catch (const Invalid &e) {
                        if (reason == e.what())
                            return;
                        throw;
                    }
                    throw Invalid("missed upstream rejection " + std::string(reason));
                };
                expect_error(read);
                ensure(cursor.size() == raw.size(), "failed response consumed the stream");
                expect_error(write);
                ++denied;
                return;
            }
            read();
            write();
        }
        ensure(reason.empty(), "missing expected failure position");
        reader.finish();
        writer.finish();
        ++passed;
    }
};

void lodestar(const fs::path &dir, Suite &suite) {
    auto source = lodestar_pin.read(dir);
    Spec s;
    for (auto row : fields(source, "id: \"", "\n    },", 8)) {
        auto start = number(row, "startSlot:"), count = number(row, "count:");
        auto slots = numbers(between(row, "slots: [", "]"));
        // Lodestar isolates slot order using default Phase0 blocks. Provide
        // parent links so the additional ancestry rule cannot mask that test.
        std::vector<SignedBeaconBlock> blocks;
        for (auto slot : slots)
            blocks.push_back(block(s, slot, blocks.empty() ? Root{} : root(s, blocks.back())));
        Text reason;
        usize at = 0;
        if (row.find("error:") != Text::npos) {
            auto code = between(row, "BlocksByRangeErrorCode.", "}");
            if (code == "BAD_SEQUENCE")
                reason = "broken block range ancestry";
            else {
                ensure(code == "UNDER_START_SLOT" || code == "OVER_MAX_SLOT", "unknown block error");
                reason = "block outside range";
            }
            at = code == "UNDER_START_SLOT" ? 0 : 1;
        }
        suite.sequence(s, {BlocksByRangeV1, wire::BlocksByRange{start, count, 1}}, blocks, reason, at);
    }
}

void teku(const fs::path &dir, Suite &suite) {
    auto source = teku_envelopes_pin.read(dir);
    auto s = fixed(Fork::Gloas, true);
    Range range{number(source, "START_SLOT = UInt64.valueOf("),
                number(source, "COUNT = UInt64.valueOf(")};
    for (auto row : fields(source, "@Test\n  void should", "\n  }", 6)) {
        if (row.find("UInt64.ZERO, UInt64.ZERO") != Text::npos) {
            // The C++ request layer rejects the empty range up front.
            try {
                Request::read(s, PayloadsByRange, wire::message(Buffer(16), s.max_payload_size));
                throw Invalid("accepted Teku empty range");
            } catch (const InvalidRequest &) {
                ++suite.denied;
            }
            continue;
        }
        std::vector<SignedExecutionPayloadEnvelope> replies;
        for (auto rest = row; rest.find("envelopeAtSlot(") != Text::npos;) {
            rest = after(rest, "envelopeAtSlot(");
            auto &e = replies.emplace_back(zero<SignedExecutionPayloadEnvelope>(s)).message;
            e.payload.slot_number = number(rest, "");
            e.beacon_block_root[0] = u8(replies.size());
        }
        ensure(!replies.empty(), "missing Teku envelope");
        bool bad = row.find("assertRejected(") != Text::npos;
        suite.sequence(s, {PayloadsByRange, range}, replies, bad ? "unexpected envelope slot" : "",
                       replies.size() - 1);
    }
    // The adjacent case changes the parent. The gap case has no proof
    // that the omitted block carried blobs, so linkage is not required.
    auto blob = teku_blobs_pin.read(dir);
    auto d = fixed(Fork::Deneb);
    for (auto test : {"void blobSidecarParentRootDoesNotMatch()",
                      "void isFirstBlobSidecarAfterAnEmptyBlobsBlock()"}) {
        auto row = between(blob, test, "\n  }");
        auto n = number(row, "currentForkFirstSlot.plus(");
        bool bad = row.find("BLOB_SIDECAR_UNKNOWN_PARENT") != Text::npos;
        auto data = blob_set(d, 0, {}, bad ? 1 : 2);
        data.push_back(blob_set(d, n, Root{9}, 1).front());
        suite.sequence(d, {BlobsByRange, Range{0, number(row, "count = UInt64.valueOf(")}}, data,
                       bad ? "disconnected sidecar range" : "", data.size() - 1);
    }
}

void prysm_blobs(Text source, Suite &suite) {
    auto s = fixed(Fork::Deneb);
    auto ranges = between(source, "func TestBlobValidatorFromRangeReq(", "\n}");
    for (auto row : fields(ranges, "name:", "\n\t\t},", 6)) {
        Range range{number(row, "StartSlot:"), number(row, "Count:")};
        bool bad = row.find("errBlobResponseOutOfBounds") != Text::npos;
        suite.sequence(s, {BlobsByRange, range}, blob_set(s, number(row, "responseSlot:"), {}, 1),
                       bad ? "blob outside range" : "");
    }

    // Prysm passes precomputed roots to a validator. Here they must come
    // from the header and a real inclusion branch. Use two distinct headers.
    auto roots = between(source, "func TestBlobValidatorFromRootReq(", "\n}");
    auto a = blob_set(s, 0, {}, 2), b = blob_set(s, 0, Root{1}, 1);
    auto root_a = hash_tree_root(s, a.front().signed_block_header.message);
    for (auto row : fields(roots, "name:", "\n\t\t},", 3)) {
        ensure(row.find("BlockRoot: rootA, Index: 0") != Text::npos, "unexpected blob id");
        auto token = between(row, "response: []blocks.ROBlob{blobSidecar", "}");
        auto reply = token == "B0" ? b.at(0) : a.at(number(token, "A"));
        bool bad = row.find("errUnrequested") != Text::npos;
        suite.sequence(s, {BlobsByRoot, Blobs{{root_a, 0}}}, std::vector{reply},
                       bad ? "unrequested or repeated response" : "");
    }

    auto table = between(source, "func TestSeqBlobValid(", "\n}");
    auto one = blob_set(s, 0, {}, number(table, "[32]byte{}, ds, "));
    auto two = blob_set(s, 1, hash_tree_root(s, one.front().signed_block_header.message),
                        number(table, "r1, ds+1, "));
    auto oops = blob_set(s, 0, hash_tree_root(s, two.front().signed_block_header.message),
                         number(table, "r2, ds, "));
    oops.at(1).signed_block_header.message.parent_root[0] ^= 1;
    auto wrong = oops.at(2);
    wrong.signed_block_header.message.state_root[0] ^= 1;
    auto oob = oops.at(3);
    oob.index = s.max_blobs(0);
    for (auto row : fields(table, "name:", "\n\t\t},", 9)) {
        std::vector<BlobSidecar> items;
        if (row.find("slices.Concat(") != Text::npos) {
            bool reverse = row.find("slices.Concat(twoBlobs, oops)") != Text::npos;
            items = reverse ? two : one;
            auto &suffix = reverse ? oops : two;
            items.insert(items.end(), suffix.begin(), suffix.end());
        } else {
            auto list = between(row, "[]blocks.ROBlob{", "}");
            while (!list.empty()) {
                auto pos = list.find(", ");
                auto entry = list.substr(0, pos);
                if (entry == "wrongRoot")
                    items.push_back(wrong);
                else if (entry == "oob")
                    items.push_back(oob);
                else {
                    auto &sidecars = entry.starts_with("oneBlobs")   ? one
                                     : entry.starts_with("twoBlobs") ? two
                                                                     : oops;
                    items.push_back(sidecars.at(number(entry, "[")));
                }
                if (pos == Text::npos)
                    break;
                list.remove_prefix(pos + 2);
            }
        }
        Text reason;
        if (row.find("err:") != Text::npos) {
            auto error = after(row, "err:");
            if (error.find("errBlobIndexOutOfBounds") != Text::npos)
                reason = "invalid blob inclusion";
            else if (error.find("errChunkResponseParentMismatch") != Text::npos)
                reason = "disconnected sidecar range";
            else if (error.find("errChunkResponseSlotNotAsc") != Text::npos)
                reason = "unordered blob slots";
            else
                reason = "nonconsecutive blobs";
        }
        usize at = row.find("len(twoBlobs)") != Text::npos ? two.size()
                   : row.find("errAt:") != Text::npos      ? number(row, "errAt:")
                                                           : 0;
        suite.sequence(s, {BlobsByRange, Range{0, 2}}, items, reason, at);
    }
}

void prysm_columns(Text source, Suite &suite) {
    auto s = fixed(Fork::Fulu);
    auto slots = between(source, "func TestIsSidecarSlotWithinBounds(", "\n}");
    Range range{number(slots, "StartSlot:"), number(slots, "Count:")};
    auto bad = [](Text row) { return row.find("isErrorExpected: true") != Text::npos; };
    for (auto row : fields(slots, "name:", "\n\t\t},", 3))
        suite.sequence(s, {ColumnsByRange, ColumnRange{range, {0}}},
                       std::vector{fulu_column(s, number(row, "slot:"), 0)},
                       bad(row) ? "unrequested column" : "");
    auto indices = between(source, "func TestIsSidecarIndexRequested(", "\n}");
    auto columns = numbers(between(indices, "Columns: []uint64{", "}"));
    for (auto row : fields(indices, "name:", "\n\t\t},", 2))
        suite.sequence(s, {ColumnsByRange, ColumnRange{{0, 1}, columns}},
                       std::vector{fulu_column(s, 0, number(row, "index:"))},
                       bad(row) ? "unrequested column" : "");

    // Preserve the source slot/index pairs, adding the inclusion branch
    // and, for the two-slot case, the parent link checked by the C++ codec.
    auto order = between(source, "func TestAreSidecarsOrdered(", "\n}");
    for (auto row : fields(order, "{name: \"", "\n", 5)) {
        std::string pairs(between(row, "sidecars: []entry{", "}}"));
        std::erase_if(pairs, [](char c) { return c == '{' || c == '}'; });
        auto list = numbers(pairs);
        std::vector<DataColumnSidecar> data;
        auto first = fulu_column(s, 1, 0);
        auto parent = hash_tree_root(s, first.signed_block_header.message);
        for (usize i = 0; i < list.size(); i += 2) {
            auto &c = data.emplace_back(fulu_column(s, list[i], list.at(i + 1)));
            if (list[i] == 2)
                c.signed_block_header.message.parent_root = parent;
        }
        suite.sequence(s, {ColumnsByRange, ColumnRange{{1, 2}, {0, 2, 3}}}, data,
                       row.find("err:") != Text::npos ? "unordered columns" : "", data.size() - 1);
    }
    auto ids = between(source, "func TestIsSidecarIndexRootRequested(", "\n}");
    auto make = [&](u64 tag, u64 index) {
        auto column = fulu_column(s, 0, index);
        column.signed_block_header.message.state_root[0] = u8(tag);
        return column;
    };
    DataColumnsByRootIdentifier wanted{};
    auto head = make(number(ids, "BlockRoot: []byte{"), 0);
    wanted.block_root = hash_tree_root(s, head.signed_block_header.message);
    wanted.columns.replace(numbers(between(ids, "Columns: []uint64{", "}")));
    for (auto row : fields(ids, "name:", "\n\t\t},", 3)) {
        auto response = make(number(row, "[fieldparams.RootLength]byte{"),
                             row.find("index:") != Text::npos ? number(row, "index:") : 0);
        suite.sequence(s, {ColumnsByRoot, Columns{wanted}}, std::vector{response},
                       bad(row) ? "unrequested or repeated response" : "");
    }
}

// Lighthouse's codec matrix constructs objects rather than literal bytes.
// Extract its arguments, then lay out the corresponding SSZ independently.
void lighthouse(const fs::path &dir) {
    auto source = lighthouse_pin.read(dir);
    auto cases = between(source, "fn test_encode_then_decode_request()", "\n    }");
    auto requests = fields(cases, "RequestType::", "(", 15);
    auto constructors = [&](Text fn) { return between(source, fn, "\n    }"); };
    auto epochs = fields(constructors("fn spec_with_all_forks_enabled()"),
                         "_fork_epoch = Some(Epoch::new(", ")", 8);
    Spec spec;
    for (usize i = 0; i < epochs.size(); ++i)
        spec.epochs[i + 1] = number(epochs[i], "");
    auto words = [](const Numbers &values) {
        Buffer data;
        for (u64 n : values)
            append(data, little(n));
        return data;
    };
    usize checked = 0;
    auto check = [&](Text name, Request q, Buffer raw, u64 limit) {
        ensure(requests.at(checked++) == name, "unexpected Lighthouse method");
        auto frame = raw.empty() ? Buffer{} : wire::message(raw, spec.max_payload_size);
        for (usize i = 0; i <= epochs.size(); ++i) {
            auto s = spec.at(FORKS.at(i));
            auto decoded = Request::read(s, q.method, frame);
            auto expected = limit;
            if (q.method == BlobsByRange)
                expected *= s.has(Fork::Electra) ? s.max_blobs_per_block_electra : s.max_blobs_per_block;
            if (q.write(s) != frame || decoded.write(s) != frame || decoded.limit(s) != expected)
                throw Invalid("Lighthouse request mismatch for " + std::string(id(q.method)) + " at " +
                              std::string(names[i]));
        }
    };
    auto ping = number(constructors("fn ping_message()"), "data:");
    check("Ping", {Ping, ping}, words({ping}), 1);
    for (auto method : {StatusV1, StatusV2}) {
        auto fields =
            constructors(method == StatusV1 ? "fn status_message_v1()" : "fn status_message_v2()");
        wire::Status status{};
        status.finalized_epoch = number(fields, "finalized_epoch: Epoch::new(");
        status.head_slot = number(fields, "head_slot: Slot::new(");
        Buffer raw(36);
        append(raw, little(status.finalized_epoch));
        append(raw, Root{});
        append(raw, little(status.head_slot));
        if (method == StatusV2) {
            status.earliest_available_slot = number(fields, "earliest_available_slot: Slot::new(");
            append(raw, little(*status.earliest_available_slot));
        }
        check("Status", {method, status}, raw, 1);
    }
    ensure(cases.find("GoodbyeReason::Fault") != Text::npos, "missing Goodbye fixture");
    check("Goodbye", {Goodbye, u64(3)}, words({3}), 1);
    for (auto method : {BlocksByRangeV1, BlocksByRange}) {
        auto args = numbers(between(source,
                                    method == BlocksByRangeV1 ? "OldBlocksByRangeRequest::new_v1("
                                                              : "OldBlocksByRangeRequest::new(",
                                    ")"));
        check("BlocksByRange", {method, wire::BlocksByRange{args.at(0), args.at(1), args.at(2)}},
              words(args), args.at(1));
    }
    check("MetaData", {MetadataV1}, {}, 1);
    auto range = [](Text body) { return Range{number(body, "start_slot:"), number(body, "count:")}; };
    auto blobs = range(constructors("fn blbrange_request()"));
    check("BlobsByRange", {BlobsByRange, blobs}, words({blobs.start, blobs.count}), blobs.count);
    auto cols = constructors("fn dcbrange_request()");
    auto list = numbers(between(cols, "columns: vec![", "]"));
    auto slots = range(cols);
    auto bytes = words({slots.start, slots.count});
    append(bytes, little(u32(20)));
    append(bytes, words(list));
    check("DataColumnsByRange", {ColumnsByRange, ColumnRange{slots, list}}, bytes,
          slots.count * list.size());
    check("MetaData", {MetadataV2}, {}, 1);
    auto count = number(after(cases, "BlocksByHeadRequest {"), "count:");
    bytes = Buffer(32);
    append(bytes, little(count));
    check("BlocksByHead", {BlocksByHead, Head{{}, count}}, bytes, count);
    auto index = number(constructors("fn blbroot_request("), "index:");
    bytes = Buffer(32);
    append(bytes, little(index));
    check("BlobsByRoot", {BlobsByRoot, Blobs{{{}, index}}}, bytes, 1);
    for (auto method : {BlocksByRootV1, BlocksByRoot})
        check("BlocksByRoot", {method, Roots{Root{}}}, Buffer(32), 1);
    DataColumnsByRootIdentifier column{};
    auto row = constructors("fn dcbroot_request(");
    list = numbers(between(row, "columns: VariableList::try_from(vec![", "]"));
    column.columns.replace(list);
    bytes.clear();
    append(bytes, little(u32(4)));
    append(bytes, Root{});
    append(bytes, little(u32(36)));
    append(bytes, words(list));
    check("DataColumnsByRoot", {ColumnsByRoot, Columns{column}}, bytes, list.size());
    ensure(checked == requests.size(), "incomplete Lighthouse request inventory");
    std::cout << "Lighthouse 15 request shapes across 9 fork contexts passed\n";
}

void run(const fs::path &dir) {
    Suite suite;
    lodestar(dir, suite);
    teku(dir, suite);
    auto source = prysm_pin.read(dir);
    prysm_blobs(source, suite);
    prysm_columns(source, suite);
    ensure(suite.passed == 13 && suite.denied == 34, "incomplete client case inventory");
    std::cout << "Lodestar, Teku and Prysm 13 accepted cases and 34 expected rejections passed\n";
    lighthouse(dir);
}
} // namespace upstream
