// SPDX-License-Identifier: GPL-3.0-only
// Client test cases from the pinned repositories, using the fixture
// conventions from eth-cl-rattle/tests/others_chain/tests/wire.rs.
#include "cl/wire.hpp"
#include "cl/topics.hpp"
#include "cl/light.hpp"
#include <sstream>
using namespace cl;
using namespace cl::wire;
using std::string;
namespace {
template <class F> void reject(F f) {
    try {
        f();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted malformed wire bytes");
}
string between(const string &s, const string &a, const string &b) {
    auto i = s.find(a);
    ensure(i != string::npos, "start of fixture missing");
    i += a.size();
    auto j = s.find(b, i);
    ensure(j != string::npos, "end of fixture missing");
    return s.substr(i, j - i);
}
std::vector<Buffer> parts(const string &s) {
    std::vector<Buffer> pieces;
    usize i = 0;
    while ((i = s.find('"', i)) != string::npos) {
        auto end = s.find('"', ++i);
        ensure(end != string::npos, "truncated fixture");
        pieces.push_back(unhex(s.substr(i, end - i)));
        i = end + 1;
    }
    return pieces;
}
void roundtrip(View raw) {
    auto encoded = message(raw, 10485760);
    ensure(std::ranges::equal(request(encoded, raw.size(), raw.size()), raw), "message roundtrip");
}
} // namespace
void wire_framing() {
    Buffer large(76800);
    for (usize i = 0; i < large.size(); ++i)
        large[i] = u8(i);
    ensure(checksum({}) == 0xa282ead8 && checksum(unhex("313233343536373839")) == 0xc78ab0e5 &&
               checksum(large) == 0x5db42102,
           "wrong CRC32C");
    roundtrip(large);
    roundtrip({});
    auto single = message(Bytes<1>{1}, 1);
    for (usize i = 0; i < single.size(); ++i)
        reject([&] { request(View(single).first(i), 1, 1); });
    for (usize i = 0; i < single.size(); ++i) {
        single[i] ^= 1;
        reject([&] { request(single, 1, 1); });
        single[i] ^= 1;
    }
    auto trailing = single;
    append(trailing, single);
    reject([&] { request(trailing, 1, 1); });
    View cursor = trailing;
    for (int i = 0; i < 2; ++i)
        ensure(payload(cursor, 1, 1) == Buffer{1}, "wrong response");
    ensure(cursor.empty(), "trailing response");
    for (string raw :
         {"ff8000", "80808080808080808002", "8080808080808080808000", "ffffffffffffffffff01"})
        reject([&] { request(unhex(raw), 1, 10485760); });
    auto skipped = unhex("800500000000000000");
    auto skip = single;
    skip.insert(skip.begin() + 11, skipped.begin(), skipped.end());
    ensure(request(skip, 1, 1) == Buffer{1}, "skippable frame");
    skip[11] = 2;
    reject([&] { request(skip, 1, 1); });
    auto over = single;
    over[0] = 4;
    for (int i = 1; i < 4; ++i)
        append(over, View(single).subspan(11));
    reject([&] { request(over, 4, 4); });
    auto bad = BlocksByRange{10, 32, 1}.encode();
    bad[16] = 0;
    reject([&] { BlocksByRange::read(bad, 128); });
    auto meta = Metadata{}.encode(2);
    meta[16] = 16;
    reject([&] { Metadata::read(meta, 2); });
}
void wire_lodestar(const fs::path &test) {
    auto dir = test / "fixtures/goerliShadowForkBlock.13249";
    auto plain = read_file(dir / "serialized.ssz"), stream = read_file(dir / "streamed.snappy");
    View in = stream;
    ensure(unframe(in, plain.size()) == plain && in.empty(), "wrong Goerli bytes");
    Spec bellatrix(false, Fork::Bellatrix);
    auto block = decode<SignedBeaconBlock>(bellatrix, plain);
    ensure(encode(bellatrix, block) == plain, "Goerli reencoding");
    roundtrip(plain);
    auto rows = text(test / "unit/encodingStrategies/sszSnappy/snappyFrames/uncompress.test.ts");
    std::istringstream lines(rows);
    string line;
    usize count = 0;
    bool valid = false;
    while (std::getline(lines, line)) {
        if (line.find("of malformedBlocks") != string::npos)
            valid = true;
        if (line.find("{name: \"") != string::npos) {
            auto raw = unhex(between(line, "raw: \"", "\""));
            auto decoded = unhex(between(line, "decoded: \"", "\""));
            if (valid)
                ensure(unsnappy(raw, decoded.size()) == decoded, "Snappy mismatch");
            else
                reject([&] { unsnappy(raw); });
            ++count;
        }
        if (line.find("it.each([\"") != string::npos) {
            auto pieces = parts(between(line, "it.each([", "]"));
            if (line.find("])(") != string::npos && !line.ends_with("])("))
                line = line.substr(line.find("])("));
            else
                std::getline(lines, line);
            for (auto &raw : pieces) {
                if (line.find("accepts valid length") != string::npos)
                    ensure(unsnappy(raw, 65536) == Buffer{65}, "length prefix");
                else
                    reject([&] { unsnappy(raw, 65536); });
                ++count;
            }
        }
    }
    ensure(count == 32, "missing Lodestar Snappy fixtures");
    auto source = text(test / "fixtures/messages.ts");
    for (string name : {"Ping", "Phase0Metadata", "AltairMetadata", "Status", "SignedBeaconBlockPhase0",
                        "SignedBeaconBlockAltair"}) {
        auto section = between(source, "export const sszSnappy" + name + ":", "\n};");
        auto join = [&](const string &prefix) {
            Buffer data;
            for (auto &piece : parts(between(section, prefix, "]")))
                append(data, piece);
            return data;
        };
        auto bytes = join("  chunks: [");
        ensure(bytes == join("asyncChunks: ["), "inconsistent chunks");
        auto data = request(bytes, 1, 10485760);
        roundtrip(data);
        Spec s(false, Fork::Phase0);
        if (name == "Ping")
            ensure(decode<u64>(s, data) == 1, "wrong ping");
        else if (name == "Status") {
            auto status = Status::read(data, false);
            ensure(status.encode() == data && status.finalized_epoch == 9 && status.head_slot == 9 &&
                       status.fork_digest == Bytes<4>{218, 218, 218, 218},
                   "wrong status");
        } else if (name.ends_with("Metadata")) {
            unsigned v = name == "Phase0Metadata" ? 1 : 2;
            auto m = Metadata::read(data, v);
            ensure(m.encode(v) == data && m.seq_number == 10 - v && !m.syncnets, "wrong metadata");
        } else {
            bool altair = name.ends_with("Altair");
            if (altair)
                s.fork = Fork::Altair;
            auto b = decode<SignedBeaconBlock>(s, data);
            ensure(b.message.slot == (altair ? 90009 : 9) && b.message.proposer_index == 9 &&
                       encode(s, b) == data,
                   "Lodestar block");
        }
    }
}
void wire_ethlambda(const fs::path &base) {
    auto dir = base / "p2p_reqresp_decode";
    Spec s(true, Fork::Gloas);
    for (auto f : FORKS)
        s.epochs[usize(f)] = f <= Fork::Gloas ? usize(f) : FAR_FUTURE;
    auto raw = [&](const string &name, usize kind) {
        auto x = read_file(dir / name);
        ensure(!x.empty() && x.front() % 16 == kind, "wrong request type");
        return Buffer(x.begin() + 1, x.end());
    };
    auto status = raw("status-v2", 1);
    auto st = Status::read(status, true);
    ensure(st.encode() == status && st.head_slot == 64 && st.earliest_available_slot == 32, "status v2");
    auto range = raw("blocks-by-range-request", 5);
    auto r = BlocksByRange::read(range, 128);
    ensure(r.encode() == range && r.count == 32 && r.start_slot == 10, "blocks by range");
    auto data = raw("metadata-v3", 4);
    auto m = Metadata::read(data, 3);
    ensure(m.encode(3) == data && m.seq_number == 9 && m.custody_group_count == 4, "metadata v3");
    auto answers = [&](const string &name, bool blocks) {
        auto x = raw(name, blocks ? 13 : 14);
        View in = x;
        for (usize i = 0; i < 2; ++i) {
            ensure(in.size() >= 5 && !in[0], "non-success response");
            Bytes<4> digest;
            std::copy_n(in.begin() + 1, 4, digest.begin());
            in = in.subspan(5);
            auto bytes = payload(in, 1, s.max_payload_size);
            s.fork = digest_fork(s, digest, {});
            u64 slot;
            if (blocks) {
                auto b = decode<SignedBeaconBlock>(s, bytes);
                slot = b.message.slot;
                ensure(slot == (i ? 42 : 3) && encode(s, b) == bytes, "wrong block response");
            } else {
                auto c = decode<DataColumnSidecar>(s, bytes);
                slot = s.has(Fork::Gloas) ? c.slot : c.signed_block_header.message.slot;
                ensure(slot == (i ? 57 : 49) && encode(s, c) == bytes, "wrong column response");
            }
            ensure(s.fork == s.fork_at(slot / s.slots_per_epoch), "inconsistent response fork");
            roundtrip(bytes);
        }
        ensure(in.empty(), "trailing responses");
    };
    answers("blocks-response-two-forks", true);
    answers("sidecars-response-two-forks", false);
    reject([&] { answers("blocks-response-max-varint", true); });
    auto unknown = read_file(base / "p2p_gossip_decode/unknown-topic");
    ensure(!unknown.empty() && unknown.front() == 7, "unexpected topic selector");
    reject([] { Topic::parse("/eth2/01020304/not_a_topic/ssz_snappy"); });
    for (string name :
         {"phase0-block-topic", "electra-block-snappy", "voluntary-exit-snappy", "snappy-length-bomb"}) {
        auto bytes = read_file(base / "p2p_gossip_decode" / name);
        ensure(bytes.size() >= 2, "short gossip");
        View view = View(bytes).subspan(2);
        if (name == "snappy-length-bomb") {
            reject([&] { unsnappy(view, s.max_payload_size); });
            continue;
        }
        auto plain =
            (bytes[1] & 128) ? unsnappy(view, s.max_payload_size) : Buffer(view.begin(), view.end());
        if (name == "voluntary-exit-snappy") {
            s.fork = Fork::Phase0;
            auto topic = Topic{fork_digest(s, 0, {}), Kind::Exit};
            auto packet = receive(s, {}, 0, topic.name(), view);
            ensure(encode(s, std::get<SignedVoluntaryExit>(packet.object)) == plain, "wrong exit");
        } else {
            s.fork = name == "phase0-block-topic" ? Fork::Phase0 : Fork::Electra;
            auto e = s.start_of(s.fork);
            auto topic = Topic{fork_digest(s, e, {}), Kind::Block};
            auto packet = (bytes[1] & 128) ? receive(s, {}, e, topic.name(), view)
                                           : Packet{topic, decode_gossip(s, Kind::Block, plain)};
            const auto &b = std::get<SignedBeaconBlock>(packet.object);
            ensure(s.fork_at(b.message.slot / s.slots_per_epoch) == s.fork && encode(s, b) == plain,
                   "wrong gossip block");
        }
    }
}
void nethermind_gossip() {
    // Nethermind.BeaconChain.Test/P2P/Gossip/Eth2MessageIdTests.cs
    Spec s(false, Fork::Fulu);
    for (auto [raw, id] : {std::pair{"051068656c6c6f", "0xd58fc6bfe68c6db632dfb39698a85bdf1ff5975a"},
                           {"ffffffff", "0xbaeefcde2929c18a17edafb95a98bd25d7faf18f"},
                           {"05106865", "0x24ffdda03b98a8f19348882134a3040afb9a29c8"},
                           {"8080c0051068656c6c6f", "0x2f2d09180ea8448bbcad0d5d83d0b818a0dba8c5"}})
        ensure(hex(gossip_id(s, "/eth2/8c9f62fe/beacon_block/ssz_snappy", unhex(raw))) == id,
               "message ID mismatch");
    auto data = unhex("051068656c6c6f");
    ensure(gossip_id(s, "A", data) != gossip_id(s, "B", data), "missing topic");
    s.fork = Fork::Phase0;
    ensure(gossip_id(s, "A", data) == gossip_id(s, "B", data), "unexpected topic");
}

void wire_topics() {
    auto genesis = chunk(unhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"));
    Spec s(false, Fork::Fulu);
    ensure(rotations(s, 0) == std::vector<u64>{0, 74240, 144896, 194048, 269568, 364032, 411392, 412672,
                                               419072, 505600},
           "rotation schedule");
    ensure(rotations(s, 412672) == std::vector<u64>{412672, 419072, 505600} &&
               rotations(s, 505601).empty(),
           "future rotations");
    auto digest = fork_digest(s, 419072, genesis);
    ensure(hex(digest) == "0x8c9f62fe" && hex(fork_digest(s, 505600, genesis)) == "0xce2153ed",
           "rotation digest");
    for (auto name :
         {"beacon_block", "beacon_aggregate_and_proof", "voluntary_exit", "proposer_slashing",
          "attester_slashing", "execution_payload", "payload_attestation_message",
          "data_column_sidecar_0", "data_column_sidecar_127"}) {
        auto expected = string("/eth2/8c9f62fe/") + name + "/ssz_snappy";
        auto topic = Topic::parse(expected);
        ensure(topic.digest == digest && topic.name() == expected, "wrong topic");
    }
    for (usize k = 0; k <= usize(Kind::SyncMessage); ++k) {
        for (usize subnet : {0, 9, 10, 127}) {
            if (k < usize(Kind::Blob) && subnet)
                continue;
            Topic t{digest, Kind(k), subnet};
            ensure(Topic::parse(t.name()) == t, "topic roundtrip");
        }
    }
    for (auto name :
         {"", "/eth2/", "/eth2/ssz_snappy", "/eth2/6A95a109/beacon_block/ssz_snappy",
          "/eth2/6a95a10/beacon_block/ssz_snappy", "/eth2/6a95a109/beacon_block/ssz",
          "/eth2/6a95a109/beacon_blocks/ssz_snappy", "/eth2/6a95a109/data_column_sidecar_/ssz_snappy",
          "/eth2/6a95a109/data_column_sidecar_01/ssz_snappy",
          "/eth2/6a95a109/data_column_sidecar_-1/ssz_snappy",
          "/eth2/6a95a109/data_column_sidecar_99999/ssz_snappy"})
        reject([&] { Topic::parse(name); });
    Topic column{digest, Kind::Column, 127};
    column.validate(s, 419072, genesis);
    reject([&] { column.validate(s, 412672, genesis); });
    ++column.subnet;
    reject([&] { column.validate(s, 419072, genesis); });
    s.epochs[usize(Fork::Izar)] = 505610;
    s.epochs[usize(Fork::Heze)] = 505605;
    s.fork = Fork::Izar;
    digest = fork_digest(s, 505610, genesis);
    for (auto kind : {Kind::SyncMessage, Kind::LightOptimistic, Kind::LightFinality, Kind::Exit,
                      Kind::Aggregate, Kind::Contribution, Kind::Change})
        reject([&] { Topic{digest, kind}.validate(s, 505610, genesis); });
    Topic{digest, Kind::Vote, 0}.validate(s, 505610, genesis);
    reject([&] { Topic{digest, Kind::Vote, 1}.validate(s, 505610, genesis); });
    Metadata m{11, {1}, 0, 12};
    auto raw = m.encode(4);
    ensure(raw.size() == 24 && Metadata::read(raw, 4).custody_group_count == 12, "metadata v4");
    raw[8] = 3;
    reject([&] { Metadata::read(raw, 4); });
    reject([&] { Metadata::read(m.encode(3), 4); });
}
