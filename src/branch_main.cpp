// SPDX-License-Identifier: GPL-3.0-only
#include "cl/column_selection.hpp"
#include "cl/column_subset.hpp"
#include "cl/execution.hpp"
#include "cl/fork_choice.hpp"
#include "cl/gossip.hpp"
#include "cl/gossipsub.hpp"
#include "cl/light.hpp"
#include "libp2p.hpp"
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <type_traits>
#include <variant>

using namespace cl;
namespace {
constexpr auto usage = R"(beacon-forks --config FILE --events FILE
             (--genesis-state-root ROOT | --anchor-state-root ROOT --anchor-block FILE)
             [--post-block-state FILE] [--snapshot-budget-mib N] [--hegota-devnet-0]
             (--target-block-root ROOT --target-state-root ROOT | --observe-mesh)
             [--peer-enr ENR | --peer-cache DIR --peer-id ID]
             [--allow-loopback] [--peer-timeout-ms N]
             (--assume-available [--kzg-setup FILE] | --require-blobs SETUP --blob-dir DIR |
              --require-columns SETUP --column-dir DIR [--column-indices LIST]
              [--anchor-column-indices LIST])
             (--assume-valid | --consensus-only |
              --engine http://127.0.0.1:PORT --jwt FILE [--bogota-time SEC])
             STATE.ssz

Replay signed events in receipt order within one fork from Deneb through Izar.
Each line contains
  SLOT OFFSET_MS block|envelope|attestation|payload_vote|slashing SSZ_FILE
  SLOT OFFSET_MS gossip TOPIC SSZ_SNAPPY_FILE
  SLOT OFFSET_MS gossipsub TOPIC FRAMED_FILE
  SLOT OFFSET_MS mesh_block
  SLOT OFFSET_MS mesh_aggregate
  SLOT OFFSET_MS mesh_envelope
  SLOT OFFSET_MS observe|observe_head
Gossip requires a full /eth2/.../ssz_snappy topic and one raw Snappy block.
For gossipsub supply one length-prefixed /meshsub/1.1.0 RPC containing only
one anonymous publication on that topic. Both operations share validation.
Use beacon_block, execution_payload, beacon_attestation_<subnet>, beacon_aggregate_and_proof,
attester_slashing, payload_attestation_message, blob_sidecar_<subnet>, data_column_sidecar_<subnet>,
proposer_preferences, execution_payload_bid, proposer_slashing, bls_to_execution_change,
sync_committee_<subnet> or sync_committee_contribution_and_proof. Ignored messages fail replay.
The last eight topics only update gossip tracking and can precede slot 1 at genesis.
Blob and column gossip require --kzg-setup or the setup from their availability
option. Valid gossip packets never substitute for the directory checks.
Use execution_payload gossip to supply the signed parent gas limit for a bid.
Current-slot attestation gossip counts from the next logged slot only.
Use a raw envelope event for a missed boundary's earlier anchor.
Start at slot 1 for Deneb, Electra, Fulu or Izar genesis, or at a trusted epoch boundary
block's slot with its signed block and post-state. Gloas and Heze require a checkpoint.
Use --hegota-devnet-0 only for legacy Heze registration encodings on that devnet.
For a missed boundary from Fulu onward, supply the trusted boundary state as
STATE.ssz and its root with --anchor-state-root. Supply the earlier signed
block with --anchor-block and its post-state with --post-block-state.
Start the event log at the boundary slot. Reports refer to block post-states.
Deneb through Fulu carry execution in the signed block. For Gloas and later checkpoints,
log the anchor envelope before observing.
End every contiguous slot with one observation. Use observe_head to omit unsigned
attestation data while tracking head and execution through a long gap. Deneb requires
observe_head. Limit 8192 slots. --snapshot-budget-mib sets the retained
state estimate (2048..65536 MiB, default 2048). Actual memory use varies.
Paths are relative to the working directory or absolute. Use 0x-prefixed roots.
For each Deneb or Electra block with commitments, --require-blobs checks every blob
sidecar. For Fulu blocks and delivered Gloas+ envelopes with blobs, --require-columns
checks columns 0..63 by default. --column-indices accepts 64 distinct
comma-separated indices in 0..127. --anchor-column-indices overrides that set
for the signed checkpoint only. Both modes include signed checkpoint payloads and read
DIR/0x<lowercase-block-root>.ssz as one uncompressed Beacon API SSZ list.
--assume-valid skips Engine execution only. --bogota-time activates V6 by timestamp.
--consensus-only skips the Engine and omits execution labels, including for a
history where no ancestral envelope establishes the execution timestamp.
Reports appear after both terminal roots and any final Engine update pass.

Use 1..32 mesh events in total, at most one per topic per slot.
Aggregates and Gloas+ execution envelopes require pinned target roots.
All events share a single authenticated peer and a 15000 ms deadline
(1..300000). Public sessions use the wall clock. Use --allow-loopback
only with local fixtures and simulated times.
--observe-mesh requires --consensus-only, a terminal mesh_block followed
by observe_head, and no target roots. Its observations are unverified.

beacon-forks --batch
Replay up to 1024 independent offline commands from stdin. Each request has a
decimal byte count, LF and that many NUL-separated argument bytes (64 KiB,
64 arguments, no trailing NUL). Omit the program name. Engine access is disabled.
Each response has a status, space, decimal byte count, LF and the corresponding
stdout (0) or stderr (1) bytes. Only the authenticated KZG setup is shared.
)";

struct Args {
    fs::path config, state_file, anchor_block, post_block, events, setup, column_dir, blob_dir;
    Root anchor{}, block{}, state{};
    Options engine;
    p2p::Targets peer;
    u64 peer_timeout_ms = 15000;
    u64 snapshot_budget_mib = 2048;
    ColumnSelection column_indices = default_column_indices;
    std::optional<ColumnSelection> anchor_indices;
    bool observe_mesh = false;
    bool hegota = false, consensus_only = false;
};

Root root(std::string_view value) {
    ensure(value.starts_with("0x") && value.size() == 66, "expected a 32-byte 0x root");
    return chunk(unhex(value));
}
u64 number(std::string_view value, const char *error) {
    u64 result = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, result);
    ensure(parsed.ec == std::errc{} && parsed.ptr == end, error);
    return result;
}
void loopback(std::string_view url) {
    constexpr std::string_view prefix = "http://127.0.0.1:";
    constexpr auto error = "expected loopback Engine http://127.0.0.1:PORT";
    ensure(url.starts_with(prefix), error);
    auto port = url.substr(prefix.size());
    ensure(!port.empty() && port.size() <= 5 && port.front() != '0' && number(port, error) <= 65535,
           error);
}
Args parse(int argc, char **argv) {
    Args a;
    std::set<std::string_view> flags;
    for (int i = 1; i < argc; ++i) {
        std::string_view flag(argv[i]);
        if (!flag.starts_with("-")) {
            ensure(!flag.empty() && a.state_file.empty(), "expected one state file");
            a.state_file = argv[i];
            continue;
        }
        ensure(flags.insert(flag).second, "duplicate option");
        if (flag == "--hegota-devnet-0") {
            a.hegota = true;
            continue;
        }
        if (flag == "--consensus-only") {
            a.consensus_only = true;
            continue;
        }
        if (flag == "--allow-loopback") {
            a.peer.loopback = true;
            continue;
        }
        if (flag == "--observe-mesh") {
            a.observe_mesh = true;
            continue;
        }
        if (flag == "--assume-valid" || flag == "--assume-available")
            continue;
        ensure(++i < argc && *argv[i] && !std::string_view(argv[i]).starts_with("--"),
               "missing option value");
        if (flag == "--config")
            a.config = argv[i];
        else if (flag == "--genesis-state-root" || flag == "--anchor-state-root")
            a.anchor = root(argv[i]);
        else if (flag == "--anchor-block")
            a.anchor_block = argv[i];
        else if (flag == "--post-block-state")
            a.post_block = argv[i];
        else if (flag == "--events")
            a.events = argv[i];
        else if (flag == "--snapshot-budget-mib") {
            constexpr auto error = "snapshot budget must be 2048..65536 MiB";
            a.snapshot_budget_mib = number(argv[i], error);
            ensure(a.snapshot_budget_mib >= 2048 && a.snapshot_budget_mib <= 65536, error);
        } else if (flag == "--peer-enr")
            a.peer.records.emplace_back(argv[i]);
        else if (flag == "--peer-cache")
            a.peer.cache = argv[i];
        else if (flag == "--peer-id")
            a.peer.ids.emplace_back(argv[i]);
        else if (flag == "--peer-timeout-ms")
            a.peer_timeout_ms = number(argv[i], "invalid peer timeout");
        else if (flag == "--require-columns" || flag == "--require-blobs" || flag == "--kzg-setup")
            a.setup = argv[i];
        else if (flag == "--column-dir")
            a.column_dir = argv[i];
        else if (flag == "--column-indices")
            a.column_indices = parse_column_indices(argv[i]);
        else if (flag == "--anchor-column-indices")
            a.anchor_indices = parse_column_indices(argv[i]);
        else if (flag == "--blob-dir")
            a.blob_dir = argv[i];
        else if (flag == "--target-block-root")
            a.block = root(argv[i]);
        else if (flag == "--target-state-root")
            a.state = root(argv[i]);
        else if (flag == "--engine") {
            loopback(argv[i]);
            a.engine.engine = argv[i];
        } else if (flag == "--jwt")
            a.engine.secret = argv[i];
        else if (flag == "--bogota-time")
            a.engine.bogota_time = number(argv[i], "invalid Bogota time");
        else
            throw Invalid("unknown option");
    }
    const auto checkpoint = flags.contains("--anchor-state-root");
    ensure(checkpoint == !a.anchor_block.empty() && checkpoint != flags.contains("--genesis-state-root"),
           "supply --genesis-state-root or both --anchor-state-root and --anchor-block");
    ensure(a.post_block.empty() || checkpoint,
           "--post-block-state requires --anchor-state-root and --anchor-block");
    a.peer.validate();
    ensure(!flags.contains("--peer-timeout-ms") ||
               (a.peer.enabled() && a.peer_timeout_ms && a.peer_timeout_ms <= 300000),
           "--peer-timeout-ms requires one peer and a timeout of 1..300000");
    if (a.observe_mesh)
        ensure(a.peer.enabled() && a.consensus_only && !flags.contains("--target-block-root") &&
                   !flags.contains("--target-state-root"),
               "--observe-mesh requires a peer, --consensus-only and no target roots");
    else
        ensure(flags.contains("--target-block-root") && flags.contains("--target-state-root"), usage);
    ensure(!a.state_file.empty() && !a.config.empty() && !a.events.empty(), usage);
    const bool assume = flags.contains("--assume-available");
    const bool columns = flags.contains("--require-columns");
    ensure(columns || !flags.contains("--column-indices"), "--column-indices requires --require-columns");
    ensure(!a.anchor_indices || (columns && checkpoint),
           "--anchor-column-indices requires --require-columns and a signed checkpoint");
    const bool blobs = flags.contains("--require-blobs");
    if (blobs || !a.blob_dir.empty()) {
        ensure(blobs && !a.blob_dir.empty(), "supply both --require-blobs and --blob-dir");
        ensure(!assume && !columns && a.column_dir.empty() && !flags.contains("--kzg-setup"),
               "--require-blobs conflicts with other availability options");
    } else {
        ensure(!columns || !flags.contains("--kzg-setup"),
               "--kzg-setup conflicts with --require-columns");
        ensure(assume || columns || !a.column_dir.empty(),
               "--assume-available is required unless using --require-blobs or --require-columns");
        ensure(assume != columns && assume == a.column_dir.empty(),
               "supply --assume-available or both --require-columns and --column-dir");
    }
    const bool engine = !a.engine.engine.empty();
    ensure(engine || !a.engine.bogota_time, "--bogota-time requires --engine");
    if (a.consensus_only)
        ensure(!engine && a.engine.secret.empty() && !flags.contains("--assume-valid"),
               "--consensus-only conflicts with --assume-valid, --engine or --jwt");
    else
        ensure(engine == !a.engine.secret.empty() && engine != flags.contains("--assume-valid"),
               "supply --assume-valid or both --engine and --jwt, or use --consensus-only");
    a.engine.update_forkchoice = engine;
    return a;
}

std::pair<std::ifstream, usize> open_limited(const fs::path &path, usize limit) {
    ensure(fs::is_regular_file(path), "expected regular input file");
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    auto size = input.tellg();
    ensure(size > 0 && u64(size) <= limit, "empty or oversized input file");
    input.seekg(0);
    return {std::move(input), static_cast<usize>(size)};
}
Buffer read_limited(const fs::path &path, usize limit, bool ssz = false) {
    auto [input, size] = open_limited(path, limit);
    Buffer bytes(size);
    ensure(bool(input.read(reinterpret_cast<char *>(bytes.data()), size)), "input read failed");
    if (ssz && path.extension() == ".ssz_snappy")
        return unsnappy(bytes, limit);
    return bytes;
}

// Charge the larger of the whole wire input and its declared SSZ size
// before decompression or updates to gossip's seen sets. Only the raw
// Snappy bytes count towards the permitted expansion ratio.
void reserve_gossip(View prefix, usize compressed, usize wire_size, usize limit, usize &remaining) {
    u64 plain = 0;
    for (usize i = 0;; ++i) {
        ensure(i < 5, "Snappy length overflow");
        ensure(i < prefix.size(), "short Snappy input");
        const auto byte = prefix[i];
        plain |= u64(byte & 127) << (7 * i);
        if (byte < 128)
            break;
    }
    ensure(plain && plain <= limit && plain <= remaining && wire_size <= remaining &&
               plain <= compressed * 64,
           "invalid Snappy length");
    remaining -= std::max(wire_size, usize(plain));
}
Buffer read_gossip(const fs::path &path, usize limit, usize &remaining) {
    auto [input, size] = open_limited(path, std::min(remaining, 32 + limit + limit / 6));
    Bytes<5> prefix;
    const auto used = std::min(prefix.size(), size);
    ensure(bool(input.read(reinterpret_cast<char *>(prefix.data()), used)), "input read failed");
    reserve_gossip(View(prefix).first(used), size, size, limit, remaining);
    Buffer bytes(size);
    std::copy_n(prefix.begin(), used, bytes.begin());
    ensure(bool(input.read(reinterpret_cast<char *>(bytes.data() + used), size - used)),
           "input read failed");
    return bytes;
}

std::optional<wire::Kind> mesh_kind(std::string_view name) {
    if (name == "mesh_block")
        return wire::Kind::Block;
    if (name == "mesh_aggregate")
        return wire::Kind::Aggregate;
    if (name == "mesh_envelope")
        return wire::Kind::Payload;
    return {};
}
struct Event {
    u64 slot, time_ms;
    std::string operation, topic;
    fs::path file;
    bool mesh() const { return mesh_kind(operation).has_value(); }
};
// These messages only update gossip tracking. They do not change block
// weights or apply operations to a state outside a signed block.
bool auxiliary(wire::Kind kind) {
    using wire::Kind;
    return kind == Kind::SyncMessage || kind == Kind::Contribution || kind == Kind::Change ||
           kind == Kind::ProposerSlashing || kind == Kind::Preferences || kind == Kind::Bid ||
           kind == Kind::Column || kind == Kind::Blob;
}
bool observation(std::string_view op) {
    return op == "observe" || op == "observe_head";
}

// Check the complete sequence and all receipt times before contacting an Engine.
std::vector<Event> schedule(const fs::path &file, const Spec &s, const Root &genesis, u64 origin,
                            u64 first, bool has_setup) {
    auto bytes = read_limited(file, 8u << 20);
    std::istringstream input(std::string(bytes.begin(), bytes.end()));
    std::vector<Event> events;
    u64 expected = first, previous = origin;
    for (std::string line; std::getline(input, line);) {
        ensure(events.size() < 65536 && line.size() <= 4096 && line.find('\0') == line.npos,
               "invalid or oversized event log");
        std::istringstream row(line);
        std::string slot, offset, op, topic, path, extra;
        ensure(bool(row >> slot >> offset >> op), "incomplete event line");
        const auto n = number(slot, "invalid event slot");
        const auto ms = number(offset, "invalid event offset");
        const bool packet = op == "gossip" || op == "gossipsub";
        const bool genesis_packet = n == 0 && first == 1 && expected == first && packet;
        ensure(genesis_packet || (n == expected && n >= first && n - first < 8192),
               "expected contiguous slots starting at the initial replay slot, at most 8192");
        ensure(ms < s.slot_duration_ms, "event offset outside slot");
        ensure(s.fork_at(n / s.slots_per_epoch) == s.fork, "event outside fixed fork");
        const auto time = add(origin, add(multiply(n, s.slot_duration_ms), ms));
        ensure(time >= previous, "event times out of order");
        previous = time;
        if (observation(op)) {
            ensure(op != "observe" || s.has(Fork::Electra), "Deneb requires observe_head");
            expected = add(expected, 1);
        } else if (const auto kind = mesh_kind(op)) {
            ensure(*kind != wire::Kind::Payload || s.has(Fork::Gloas), "envelope requires Gloas or later");
            const auto epoch = n / s.slots_per_epoch;
            const wire::Topic subscription{fork_digest(s, epoch, genesis), *kind};
            subscription.validate(s, epoch, genesis);
            topic = subscription.name();
        } else if (packet) {
            ensure(bool(row >> topic >> path), op == "gossip" ? "expected gossip topic and Snappy file"
                                                            : "expected gossip topic and GossipSub file");
            const auto parsed = wire::Topic::parse(topic);
            using wire::Kind;
            ensure(parsed.kind != Kind::Column || has_setup,
                   "unsupported branch gossip topic without --kzg-setup or --require-columns");
            ensure(parsed.kind != Kind::Blob || has_setup,
                   "blob gossip requires --kzg-setup or --require-blobs");
            ensure(!genesis_packet || auxiliary(parsed.kind), "unsupported genesis gossip topic");
            ensure(parsed.kind == Kind::Block || parsed.kind == Kind::Payload ||
                       parsed.kind == Kind::Vote || parsed.kind == Kind::Aggregate ||
                       parsed.kind == Kind::AttesterSlashing || parsed.kind == Kind::PayloadVote ||
                       auxiliary(parsed.kind),
                   "unsupported branch gossip topic");
            parsed.validate(s, n / s.slots_per_epoch, genesis);
        } else {
            ensure(op == "block" || op == "envelope" || op == "attestation" || op == "payload_vote" ||
                       op == "slashing",
                   "unknown event operation");
            ensure(op != "envelope" || s.has(Fork::Gloas), "envelope requires Gloas or later");
            ensure(op != "payload_vote" || s.has(Fork::Gloas), "payload_vote requires Gloas or later");
            ensure(bool(row >> path), "missing event SSZ file");
        }
        ensure(!(row >> extra), "unexpected event fields");
        events.push_back({n, time, std::move(op), std::move(topic), path});
    }
    ensure(input.eof() && !input.bad() && !events.empty() && observation(events.back().operation),
           "missing terminal observation");
    return events;
}

// A receipt can be delayed. Check the object's own slot before choosing to
// decode it with the store's fixed SSZ schema, even for a valid receipt time.
u64 fixed_slot(const Spec &s, View raw, usize at, const char *error) {
    const auto slot = read_slot(raw, at);
    ensure(s.fork_at(slot / s.slots_per_epoch) == s.fork, error);
    return slot;
}
SignedBeaconBlock read_block(const Spec &s, View raw, u64 current, bool anchor = false) {
    const auto at = offset_at(raw, 0);
    const auto slot = fixed_slot(s, raw, at, "block outside fixed fork");
    ensure(at == Codec<SignedBeaconBlock>::layout(s, {}).size, "noncanonical signed block offset");
    ensure(anchor ? slot == current : slot <= current,
           anchor ? "anchor block mismatch" : "future beacon block");
    return decode<SignedBeaconBlock>(s, raw);
}
SignedExecutionPayloadEnvelope read_envelope(const Spec &s, View raw, u64 current) {
    const auto at = offset_at(raw, 0);
    ensure(at == Codec<SignedExecutionPayloadEnvelope>::layout(s, {}).size,
           "noncanonical signed envelope offset");
    const auto payload = offset_at(raw, at);
    ensure(payload == Codec<ExecutionPayloadEnvelope>::layout(s, {}).size,
           "noncanonical envelope payload offset");
    // In both supported ePBS schemas slot_number ends the payload's fixed section.
    const auto pos = at + payload + Codec<ExecutionPayload>::layout(s, {}).size - sizeof(u64);
    ensure(fixed_slot(s, raw, pos, "envelope outside fixed fork") <= current,
           "future execution envelope");
    return decode<SignedExecutionPayloadEnvelope>(s, raw);
}

wire::GossipObject read_event(const Spec &s, const Root &genesis, const Event &event, Gossip &gossip,
                              const Kzg *setup, usize &remaining, u64 receipt, View publication) {
    if (!event.topic.empty()) {
        const auto epoch = event.slot / s.slots_per_epoch;
        Buffer bytes;
        View raw;
        if (event.mesh()) {
            raw = publication;
            reserve_gossip(raw, raw.size(), raw.size(), s.max_payload_size, remaining);
        } else if (event.operation == "gossipsub") {
            const p2p::gossipsub::Codec codec(s, genesis, epoch);
            bytes = read_limited(event.file, std::min(remaining, codec.max_message_size()));
            raw = codec.single_publication(bytes, wire::Topic::parse(event.topic));
            reserve_gossip(raw, raw.size(), bytes.size(), s.max_payload_size, remaining);
        } else {
            bytes = read_gossip(event.file, s.max_payload_size, remaining);
            raw = bytes;
        }
        gossip.time_ms(receipt);
        try {
            auto packet = gossip.receive(epoch, event.topic, raw, setup);
            if (auto *proof = std::get_if<SignedAggregateAndProof>(&packet.object))
                return std::move(proof->message.aggregate);
            return std::move(packet.object);
        } catch (const Ignore &e) {
            throw Invalid(std::string("gossip ignored: ") + e.what());
        }
    }
    auto raw = read_limited(event.file, std::min<usize>(s.max_payload_size, remaining), true);
    remaining -= raw.size();
    const auto &op = event.operation;
    if (op == "block")
        return read_block(s, raw, event.slot);
    if (op == "envelope")
        return read_envelope(s, raw, event.slot);
    if (op == "attestation") {
        fixed_slot(s, raw, sizeof(u32), "attestation outside fixed fork");
        return decode<Attestation>(s, raw);
    }
    if (op == "payload_vote") {
        fixed_slot(s, raw, sizeof(u64) + sizeof(Root), "payload vote outside fixed fork");
        return decode<PayloadAttestationMessage>(s, raw);
    }
    // Each IndexedAttestation begins with its attesting_indices offset.
    ensure(op == "slashing", "unknown event operation");
    for (usize at : {usize(0), sizeof(u32)})
        fixed_slot(s, raw, usize(offset_at(raw, at)) + sizeof(u32), "slashing outside fixed fork");
    return decode<AttesterSlashing>(s, raw);
}

// Gossip checks signatures and subnet/aggregator duties at receipt. Fork
// choice checks the target branch and signatures when a vote becomes eligible.
// Keep signed values, never references or store indices that prune can move.
class PendingVotes {
    using Vote = std::variant<SingleAttestation, Attestation>;
    std::deque<Vote> votes;
    usize bytes = 0;

  public:
    template <class T> void receive(ForkChoice &store, const T &vote) {
        if (vote.data.slot < store.slot())
            return store.attest(vote);
        ensure(vote.data.slot == store.slot(), "future gossip attestation");
        usize size = sizeof(Vote);
        if constexpr (std::is_same_v<T, Attestation>)
            size += vote.aggregation_bits.bytes.size() + vote.committee_bits.bytes.size() +
                    vote.pq_signatures.size() * sizeof(PqSignature);
        ensure(votes.size() < 4096 && size <= (16u << 20) - bytes,
               "pending gossip attestation limit exceeded");
        votes.emplace_back(vote);
        bytes += size;
    }
    void apply(ForkChoice &store) {
        for (const auto &vote : votes)
            std::visit([&](const auto &a) { store.attest(a); }, vote);
        votes.clear();
        bytes = 0;
    }
};

SignedBeaconBlock checked_anchor(const Args &a, const Spec &s, BeaconState &state,
                                 const Root &expected) {
    const bool genesis = a.anchor_block.empty();
    ensure(state.fork.epoch == s.start_of(s.fork) && !state.validators.empty() &&
               state.genesis_validators_root != Root{},
           genesis ? "invalid genesis registry" : "invalid anchor registry or fork");
    ensure(hash_tree_root(s, state) == expected, genesis                ? "genesis state root mismatch"
                                                 : a.post_block.empty() ? "anchor state root mismatch"
                                                                        : "wrong post-block state");
    const auto &header = state.latest_block_header;
    ensure(header.slot == state.slot && header.state_root == Root{}, "expected anchor block post-state");
    const auto block_root = latest_root(s, state, expected);
    if (genesis) {
        auto anchor = zero<BeaconBlock>(s);
        anchor.state_root = expected;
        if (s.has(Fork::Gloas))
            anchor.body.signed_execution_payload_bid.message = state.latest_execution_payload_bid;
        ensure(hash_tree_root(s, anchor) == block_root, "genesis block mismatch");
        return {.message = std::move(anchor)};
    }
    // expect_block_signature reconstructs the message from the state's header.
    // First bind the entire supplied block, including the body, to that header.
    auto block = read_block(s, read_limited(a.anchor_block, s.max_payload_size, true), state.slot, true);
    ensure(block.message.state_root == expected && hash_tree_root(s, block.message) == block_root,
           "anchor block mismatch");
    Shared cache;
    Step step(s, state, cache);
    step.expect_block_signature(block);
    step.settle();
    const auto &body = block.message.body;
    if (s.has(Fork::Gloas))
        ensure(body.signed_execution_payload_bid.message == state.latest_execution_payload_bid &&
                   state.latest_execution_payload_bid.slot == state.slot,
               "anchor bid mismatch");
    else
        ensure(body.execution_payload.timestamp == step.time_at(state.slot) &&
                   execution_header(s, body.execution_payload) == state.latest_execution_payload_header,
               "anchor execution header mismatch");
    return block;
}

// A checkpoint has already transitioned. Recreate its pre-ePBS execution request
// from the authenticated body and parent, just as process_execution_payload does.
NewPayloadRequest block_request(const Spec &s, const BeaconBlock &anchor) {
    const auto &body = anchor.body;
    ensure(has_whole_transactions(body.execution_payload), "empty transaction");
    ensure(body.blob_kzg_commitments.size() <= s.max_blobs(anchor.slot / s.slots_per_epoch),
           "too many anchor blobs");
    NewPayloadRequest request;
    request.execution_payload = body.execution_payload;
    request.parent_beacon_block_root = anchor.parent_root;
    request.execution_requests = body.execution_requests;
    for (const auto &commitment : body.blob_kzg_commitments)
        request.versioned_hashes.push_back(versioned_hash(commitment));
    return request;
}

usize check_columns(const Spec &s, const Root &id, u64 slot, std::span<const Pubkey> keys,
                    const fs::path &dir, const ColumnSelection &indices, const Kzg &kzg, usize &remaining,
                    const SignedBeaconBlockHeader *fulu = nullptr) {
    if (keys.empty())
        return 0;
    // The SSZ list also has a four-byte offset per variable-size sidecar.
    const auto width = fulu ? fulu_column_sidecar_width(s, id, slot, keys.size())
                            : column_sidecar_width(s, id, slot, keys);
    const auto size = multiply(indices.size(), add(4, width));
    ensure(size <= (64u << 20) && size <= remaining, "oversized column subset response");
    auto data = read_limited(dir / (hex(id) + ".ssz"), size);
    verify_column_subset(s, id, slot, keys, indices, data, kzg, fulu);
    remaining -= data.size();
    return indices.size();
}

// Unlike columns, a Beacon API list of Deneb or Electra blob sidecars has
// fixed-size elements. Exact length and unique indices require full coverage.
usize check_blobs(const Spec &s, const Root &id, const SignedBeaconBlockHeader &header,
                  std::span<const Pubkey> keys, const fs::path &dir, const Kzg &kzg, usize &remaining) {
    const auto width = Codec<BlobSidecar>::fixed(s);
    ensure(width && width != dynamic, "invalid blob sidecar width");
    const auto size = multiply(keys.size(), width);
    ensure(size <= (64u << 20) && size <= remaining, "oversized blob sidecar response");
    auto data = read_limited(dir / (hex(id) + ".ssz"), size);
    ensure(data.size() == size, "incomplete blob sidecar response");
    remaining -= data.size();
    std::vector<bool> seen(keys.size());
    for (usize at = 0; at < size; at += width) {
        const auto sidecar = decode<BlobSidecar>(s, View(data).subspan(at, width));
        const auto index = sidecar.index;
        ensure(index < keys.size() && !seen[index], "wrong or duplicate blob index");
        ensure(sidecar.signed_block_header == header, "wrong signed blob header");
        ensure(sidecar.kzg_commitment == keys[index] && blob_included(s, sidecar),
               "blob commitment inclusion");
        ensure(kzg.blob(sidecar), "invalid blob proof");
        seen[index] = true;
    }
    return keys.size();
}

// Apply the same bounds and diagnostics to standalone and batch commands.
// Size the opened file and reject a short read or trailing bytes.
Buffer read_setup(const fs::path &path) {
    constexpr auto invalid = "invalid KZG trusted setup file";
    std::error_code ec;
    ensure(path.extension() != ".ssz_snappy" && fs::is_regular_file(path, ec), invalid);
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    const auto size = input.tellg();
    ensure(size >= 0 && u64(size) <= (2u << 20), invalid);
    ensure(size != 0, "wrong KZG trusted setup");
    input.seekg(0);
    Buffer bytes(static_cast<usize>(size));
    ensure(input.read(reinterpret_cast<char *>(bytes.data()), size) &&
               input.peek() == std::char_traits<char>::eof() && !input.bad(),
           invalid);
    return bytes;
}

// Compare the actual bytes on every request, even for a repeated filename.
// Only retain a transcript once the pinned digest and c-kzg load have passed.
struct BatchSetup {
    Buffer transcript;
    std::optional<Kzg> setup;

    const Kzg &get(Buffer bytes) {
        if (setup)
            ensure(bytes == transcript, "wrong KZG trusted setup");
        else {
            setup.emplace(bytes);
            transcript = std::move(bytes);
        }
        return *setup;
    }
};

// The only Status inputs are the checked branch and its state. The remote
// head is never a target or evidence of finality. Only an authenticated
// loopback fixture may use the event log as the gossip clock.
class MeshReader {
    const Args &args;
    const Spec &spec;
    const Root &genesis;
    ForkChoice &store;
    Enr peer;
    Bytes<4> digest;
    p2p::gossipsub::SubscriptionStream subscription;
    std::optional<p2p::MeshConnection> connection;
    u64 fixture_ms = 0, observed = 0;

    u64 clock() {
        u64 ms = fixture_ms;
        if (!args.peer.loopback) {
            using namespace std::chrono;
            const auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
            ensure(now >= 0 && u64(now) >= store.genesis_ms(), "invalid mesh clock");
            ms = u64(now);
        }
        ensure(ms >= observed, "mesh clock moved backwards");
        observed = ms;
        return ms;
    }
    u64 current_slot() { return (clock() - store.genesis_ms()) / spec.slot_duration_ms; }
    void connect(u64 now) {
        const auto head = store.head().root;
        const auto &state = store.state(head);
        const auto &cp = state.finalized_checkpoint;
        wire::Status status{digest, cp.root, cp.epoch, head, state.latest_block_header.slot, {}};
        if (spec.has(Fork::Fulu))
            status.earliest_available_slot = add(status.head_slot, 1);
        p2p::MeshStream stream{[this](View input, bool eof) { subscription.receive(input, eof, clock()); },
                               [this] { return subscription.next_write(); },
                               [this] { return subscription.complete(); }};
        connection.emplace(peer, args.peer.loopback, args.peer_timeout_ms, spec, genesis, now, status,
                           std::move(stream), [this] { return current_slot(); });
    }

  public:
    MeshReader(const Args &a, const Spec &s, const Root &root, ForkChoice &choice, const Event &first,
               std::span<const wire::Topic> topics)
        : args(a), spec(s), genesis(root), store(choice),
          peer(a.peer.resolve(s, first.slot / s.slots_per_epoch, root).front()),
          digest(topics.front().digest),
          subscription(s, root, first.slot / s.slots_per_epoch, topics) {}

    Buffer receive(const Event &event) {
        fixture_ms = event.time_ms;
        if (!subscription.complete()) {
            const auto now = current_slot();
            ensure(now <= event.slot && event.slot - now <= 1 &&
                       spec.fork_at(now / spec.slots_per_epoch) == spec.fork &&
                       fork_digest(spec, now / spec.slots_per_epoch, genesis) == digest,
                   "mesh event requires the current or next slot on the same fork");
            if (!connection)
                connect(now);
        }
        connection->poll();
        // Loopback fixtures supply simulated times per event. On a public
        // connection, queued packets keep the time their RPC completed.
        const auto receipt = args.peer.loopback ? clock() : subscription.receipt_ms();
        ensure(receipt >= store.time_ms() && receipt >= event.time_ms &&
                   (receipt - store.genesis_ms()) / spec.slot_duration_ms == event.slot,
               "mesh message received outside the requested slot");
        store.tick(receipt);
        return subscription.take();
    }
};

std::string replay(const Args &a, BatchSetup *batch) {
    auto config = read_limited(a.config, 1u << 20);
    auto s = read_network(std::string(config.begin(), config.end()));
    ensure(s.checks_signatures && s.slots_per_epoch && s.slot_duration_ms && s.max_payload_size &&
               s.max_payload_size <= (64u << 20),
           "expected signed replay network");
    // A mainnet epoch checkpoint already exceeds 300 MiB. File replay
    // authenticates its anchor block and state just as peer replay does.
    const auto state_limit = (a.peer.enabled() || !a.anchor_block.empty()) ? 512u << 20 : 128u << 20;
    auto bytes = read_limited(a.state_file, state_limit, true);
    const auto slot = read_slot(bytes, 40);
    if (a.anchor_block.empty())
        ensure(slot == 0, "expected a genesis state");
    else
        ensure(slot && slot % s.slots_per_epoch == 0, "expected nonzero epoch boundary anchor");
    s.fork = s.fork_at(slot / s.slots_per_epoch);
    ensure(s.has(Fork::Deneb) && s.fork <= Fork::Izar, "unsupported replay fork");
    ensure(s.fork != Fork::Gloas || slot, "Gloas requires a checkpoint");
    ensure(s.fork != Fork::Heze || slot, "Heze requires a checkpoint");
    if (a.hegota) {
        enable_hegota_devnet_0(s);
        ensure(s.fork == Fork::Heze, "--hegota-devnet-0 requires a Heze checkpoint");
    }
    ensure(!s.has(Fork::Gloas) || (s.ptc_seats() && s.ptc_seats() <= 4096),
           "invalid payload committee size");
    const bool columns = !a.column_dir.empty(), blobs = !a.blob_dir.empty();
    ensure(!columns || s.has(Fork::Fulu), "--require-columns requires Fulu or later");
    ensure(!blobs || !s.has(Fork::Fulu), "--require-blobs requires Deneb or Electra");
    ensure(a.post_block.empty() || s.has(Fork::Fulu), "--post-block-state requires Fulu or later");
    ensure(s.has(Fork::Gloas) || !a.engine.bogota_time, "--bogota-time requires Gloas or later");
    // Bound simultaneous snapshots separately from the total replay length.
    // The SSZ size is an estimate, not the heap cost of a decoded snapshot.
    auto snapshot_size = bytes.size();
    auto state = load_state(s, bytes);
    Buffer{}.swap(bytes);
    std::optional<BeaconState> post;
    if (!a.post_block.empty()) {
        ensure(hash_tree_root(s, state) == a.anchor, "anchor state root mismatch");
        const auto &header = state.latest_block_header;
        ensure(header.slot && header.slot < slot && header.state_root != Root{} &&
                   slot - header.slot <= std::min<u64>(8192, s.slots_per_historical_root),
               "expected a missed epoch boundary");
        ensure(s.fork_at(header.slot / s.slots_per_epoch) == s.fork,
               "post-block state outside fixed fork");
        if (s.has(Fork::Gloas))
            ensure(state.latest_execution_payload_bid.block_hash != state.latest_block_hash,
                   "expected a pending bid after missed slots");
        auto raw = read_limited(a.post_block, state_limit, true);
        ensure(fixed_slot(s, raw, 40, "post-block state outside fixed fork") == header.slot,
               "wrong post-block state");
        snapshot_size = std::max(snapshot_size, raw.size());
        auto post_spec = s;
        post = load_state(post_spec, raw);
    }
    const auto snapshots = (a.snapshot_budget_mib << 20) / snapshot_size;
    const auto capacity = std::min<usize>(256, snapshots - (post ? 1 : 0));
    auto signed_anchor = checked_anchor(a, s, post ? *post : state,
                                        post ? state.latest_block_header.state_root : a.anchor);
    const auto &anchor = signed_anchor.message;
    const auto genesis = state.genesis_validators_root;
    ForkChoice store = post ? ForkChoice(s, std::move(state), anchor, std::move(*post))
                            : ForkChoice(s, std::move(state), anchor);
    const auto events =
        schedule(a.events, s, genesis, store.genesis_ms(), slot ? slot : 1, !a.setup.empty());
    const Event *first_mesh = nullptr, *last_mesh = nullptr;
    const Event *last_block = nullptr, *last_aggregate = nullptr, *last_envelope = nullptr;
    std::vector<wire::Topic> mesh_topics;
    for (const auto &event : events) {
        if (!event.mesh())
            continue;
        if (!first_mesh)
            first_mesh = &event;
        ensure(mesh_topics.size() < p2p::gossipsub::SubscriptionStream::max_blocks, "too many mesh messages");
        const auto topic = wire::Topic::parse(event.topic);
        auto record = [&](const Event *&previous, const char *error) {
            ensure(!previous || event.slot > previous->slot, error);
            previous = &event;
        };
        if (topic.kind == wire::Kind::Block)
            record(last_block, "expected one mesh_block event per slot");
        else if (topic.kind == wire::Kind::Aggregate)
            record(last_aggregate, "expected one mesh_aggregate event per slot");
        else
            record(last_envelope, "expected one mesh_envelope event per slot");
        ensure(mesh_topics.empty() || topic.digest == mesh_topics.front().digest,
               "mesh events must share one fork digest");
        mesh_topics.push_back(topic);
        last_mesh = &event;
    }
    ensure(bool(first_mesh) == a.peer.enabled(),
           last_envelope ? "mesh_envelope events require one explicit peer"
           : last_aggregate ? "mesh_aggregate events require one explicit peer"
                            : "mesh_block events require one explicit peer");
    std::optional<MeshReader> mesh;
    if (first_mesh) {
        if (a.observe_mesh)
            ensure(!last_aggregate && !last_envelope && events.size() >= 2 &&
                       last_mesh == &events[events.size() - 2] && events.back().operation == "observe_head",
                   "--observe-mesh requires a final mesh_block and observe_head");
        mesh.emplace(a, s, genesis, store, *first_mesh, mesh_topics);
    }
    Gossip gossip(store);

    std::optional<Kzg> local;
    const Kzg *kzg = nullptr;
    if (columns)
        ensure(fs::is_directory(a.column_dir), "expected column directory");
    if (blobs)
        ensure(fs::is_directory(a.blob_dir), "expected blob directory");
    if (!a.setup.empty()) {
        auto transcript = read_setup(a.setup);
        kzg = batch ? &batch->get(std::move(transcript)) : &local.emplace(std::move(transcript));
    }
    Execution execute;
    NotifyForkchoice notify;
    if (!a.engine.engine.empty()) {
        const auto &secret = a.engine.secret;
        ensure(fs::is_regular_file(secret) && secret.extension() != ".ssz_snappy" &&
                   fs::file_size(secret) <= 4096,
               "invalid Engine JWT file");
        // Keep libcurl on loopback even if the parent process uses a proxy.
        ensure(setenv("no_proxy", "127.0.0.1", 1) == 0 && setenv("NO_PROXY", "127.0.0.1", 1) == 0,
               "cannot disable proxy for loopback Engine");
        execute = engine_client(a.engine, false, &notify);
    }
    std::ostringstream output;
    output.exceptions(std::ios::failbit | std::ios::badbit);
    ForkchoiceUpdate update{};
    std::set<Root> envelopes;
    const auto anchor_id = a.anchor_indices || (slot && !s.has(Fork::Gloas))
                               ? hash_tree_root(s, anchor) : Root{};
    usize remaining = 1u << 30, verified_columns = 0, verified_blobs = 0;
    auto validate = [&](const Spec &fork, const NewPayloadRequest &request, const Root &id,
                        const SignedBeaconBlock *block = nullptr) {
        ensure(execution_hash(fork, request) == request.execution_payload.block_hash,
               "execution block hash mismatch");
        if (columns || blobs) {
            const auto &indices = a.anchor_indices && id == anchor_id ? *a.anchor_indices : a.column_indices;
            if (block) {
                // The transition (or checkpoint) has checked this exact signed
                // block. The child post-state is not in the store until we return.
                const auto &b = block->message;
                const auto &keys = b.body.blob_kzg_commitments;
                if (!keys.empty()) {
                    const SignedBeaconBlockHeader header{{b.slot, b.proposer_index, b.parent_root,
                                                          b.state_root, hash_tree_root(fork, b.body)},
                                                         block->signature};
                    if (blobs)
                        verified_blobs +=
                            check_blobs(fork, id, header, keys.items(), a.blob_dir, *kzg, remaining);
                    else
                        verified_columns += check_columns(fork, id, b.slot, keys.items(), a.column_dir,
                                                          indices, *kzg, remaining, &header);
                }
            } else {
                ensure(columns, "unexpected execution envelope");
                const auto &state = store.state(id);
                const auto &keys = state.latest_execution_payload_bid.blob_kzg_commitments;
                verified_columns += check_columns(fork, id, state.slot, keys.items(), a.column_dir,
                                                  indices, *kzg, remaining);
            }
        }
        if (execute)
            execute(fork, request);
        return Verdict{Verdict::Valid};
    };
    // Before Gloas the signed block itself carries the payload. Synthetic
    // genesis has no payload to submit.
    if (!s.has(Fork::Gloas) && slot)
        validate(s, block_request(s, anchor), anchor_id, &signed_anchor);
    PendingVotes pending;
    usize mesh_blocks = 0, mesh_aggregates = 0, mesh_envelopes = 0;
    for (const auto &event : events) {
        const auto before = store.slot();
        // A scheduled receive specifies the earliest acceptable arrival.
        // Two topics may become ready together after both lower bounds.
        ensure(event.mesh() || event.time_ms >= store.time_ms(), "event precedes mesh message receipt");
        store.tick(std::max(event.time_ms, store.time_ms()));
        if (store.slot() != before)
            pending.apply(store);
        const auto &op = event.operation;
        if (observation(op)) {
            const auto tip = store.head();
            std::optional<AttestationData> vote;
            if (op == "observe")
                vote = store.attestation_data();
            const auto confirmed = store.confirm_slot().confirmed;
            if (!a.consensus_only)
                update = store.confirmed_execution_update();
            const auto head_slot = store.state(tip.root).slot;
            const auto post = hash_tree_root(s, store.state(tip.root));
            const bool last = !a.observe_mesh && &event == &events.back();
            if (last) {
                ensure(tip.root == a.block, "target block root mismatch");
                ensure(post == a.state, "target state root mismatch");
            }
            const auto removed = store.prune();
            const auto *branch = tip.status == Branch::Full    ? "full"
                                 : tip.status == Branch::Empty ? "empty"
                                                               : "pending";
            output << "{\"slot\":" << event.slot << ",\"head_slot\":" << head_slot << ",\"head\":\""
                   << hex(tip.root) << "\",\"state\":\"" << hex(post) << "\",\"branch\":\"" << branch
                   << "\"";
            if (vote)
                output << ",\"index\":" << vote->index << ",\"source_epoch\":" << vote->source.epoch
                       << ",\"target_epoch\":" << vote->target.epoch << ",\"target_root\":\""
                       << hex(vote->target.root) << "\"";
            output << ",\"finalized_epoch\":" << store.finalized().epoch;
            if (!a.consensus_only)
                output << ",\"execution\":\"" << hex(update.head) << "\",\"safe\":\"" << hex(update.safe)
                       << "\",\"finalized\":\"" << hex(update.finalized) << "\"";
            output << ",\"removed\":" << removed << ",\"retained\":" << store.size();
            output << ",\"confirmed\":\"" << hex(confirmed) << "\"";
            if (last_block)
                output << ",\"mesh_blocks\":" << mesh_blocks;
            if (last_aggregate)
                output << ",\"mesh_aggregates\":" << mesh_aggregates;
            if (last_envelope)
                output << ",\"mesh_envelopes\":" << mesh_envelopes;
            if (columns)
                output << ",\"availability\":\"verified\",\"verified_columns\":" << verified_columns;
            else if (blobs)
                output << ",\"availability\":\"verified\",\"verified_blobs\":" << verified_blobs;
            else
                output << ",\"availability\":\"assumed\"";
            const char *mode = a.consensus_only ? "consensus_only" : execute ? "engine" : "assumed";
            output << ",\"execution_mode\":\"" << mode << "\",\"verified\":" << std::boolalpha << last
                   << "}\n";
            continue;
        }

        // Gossip validates the packet. Only this common path mutates fork
        // choice and submits payloads. Preserve the object's own fork and
        // slot bounds even within the gossip clock disparity allowance.
        Buffer publication;
        if (event.mesh()) {
            publication = mesh->receive(event);
            if (&event == last_mesh)
                mesh.reset();
        }
        const auto object = read_event(s, genesis, event, gossip, kzg, remaining, store.time_ms(),
                                       publication);
        auto same_fork = [&](u64 at) { return s.fork_at(at / s.slots_per_epoch) == s.fork; };
        if (const auto *block = std::get_if<SignedBeaconBlock>(&object)) {
            ensure(same_fork(block->message.slot), "block outside fixed fork");
            ensure(block->message.slot <= event.slot, "future beacon block");
            if (op == "mesh_block")
                ensure(block->message.slot == event.slot, "wrong mesh block slot");
            ensure(a.post_block.empty() || block->message.slot > slot,
                   "block conflicts with trusted missed slots");
            // ForkChoice accepts a known root to retry previously unknown
            // vote targets. A replay must validate each supplied signature.
            const auto id = hash_tree_root(s, block->message);
            ensure(!store.contains(id), "duplicate beacon block");
            ensure(store.size() < capacity, "retained state limit exceeded");
            if (!s.has(Fork::Gloas))
                store.block(*block, true, [&](const Spec &fork, const NewPayloadRequest &request) {
                    return validate(fork, request, id, block);
                });
            else
                store.block(*block, true, {});
            mesh_blocks += op == "mesh_block";
        } else if (const auto *envelope = std::get_if<SignedExecutionPayloadEnvelope>(&object)) {
            const auto at = envelope->message.payload.slot_number;
            ensure(same_fork(at), "envelope outside fixed fork");
            ensure(at <= event.slot, "future execution envelope");
            const auto id = envelope->message.beacon_block_root;
            ensure(envelopes.insert(id).second, "duplicate execution envelope");
            // ForkChoice authenticates the envelope before this synchronous callback.
            // Look up this branch's bid only here, never across a prune operation.
            store.envelope(*envelope, true, [&, id](const Spec &fork, const NewPayloadRequest &request) {
                return validate(fork, request, id);
            });
            mesh_envelopes += op == "mesh_envelope";
        } else if (const auto *single = std::get_if<SingleAttestation>(&object)) {
            ensure(same_fork(single->data.slot), "attestation outside fixed fork");
            pending.receive(store, *single);
        } else if (const auto *attestation = std::get_if<Attestation>(&object)) {
            ensure(same_fork(attestation->data.slot), "attestation outside fixed fork");
            if (event.topic.empty())
                store.attest(*attestation);
            else
                pending.receive(store, *attestation);
            mesh_aggregates += op == "mesh_aggregate";
        } else if (const auto *vote = std::get_if<PayloadAttestationMessage>(&object)) {
            ensure(same_fork(vote->data.slot), "payload vote outside fixed fork");
            ensure(vote->data.slot == event.slot &&
                       vote->data.slot == store.state(vote->data.beacon_block_root).slot,
                   "payload vote slot mismatch");
            store.payload_vote(*vote);
        } else if (const auto *slashing = std::get_if<AttesterSlashing>(&object)) {
            ensure(same_fork(slashing->attestation_1.data.slot) &&
                       same_fork(slashing->attestation_2.data.slot),
                   "slashing outside fixed fork");
            ensure(slashing->attestation_1.data.slot <= event.slot &&
                       slashing->attestation_2.data.slot <= event.slot,
                   "future slashing evidence");
            store.slash(*slashing);
        } else if (const auto *blob = std::get_if<BlobSidecar>(&object)) {
            ensure(same_fork(blob->signed_block_header.message.slot), "blob outside fixed fork");
        } else if (const auto *column = std::get_if<DataColumnSidecar>(&object)) {
            // Gossip checks the Fulu signed header or the known ePBS block's
            // commitments. No column here counts towards envelope availability.
            const auto at = s.has(Fork::Gloas) ? column->slot : column->signed_block_header.message.slot;
            ensure(same_fork(at), "column outside fixed fork");
        } else if (const auto *msg = std::get_if<SyncCommitteeMessage>(&object)) {
            ensure(same_fork(msg->slot), "sync message outside fixed fork");
        } else if (const auto *proof = std::get_if<SignedContributionAndProof>(&object)) {
            ensure(same_fork(proof->message.contribution.slot), "sync contribution outside fixed fork");
        } else if (const auto *evidence = std::get_if<ProposerSlashing>(&object)) {
            ensure(same_fork(evidence->signed_header_1.message.slot) &&
                       same_fork(evidence->signed_header_2.message.slot),
                   "proposer slashing outside fixed fork");
        } else if (const auto *preferences = std::get_if<SignedProposerPreferences>(&object)) {
            ensure(same_fork(preferences->message.proposal_slot), "proposal outside fixed fork");
        } else if (const auto *bid = std::get_if<SignedExecutionPayloadBid>(&object)) {
            ensure(same_fork(bid->message.slot), "bid outside fixed fork");
        } else if (!std::holds_alternative<SignedBlsToExecutionChange>(object))
            throw Invalid("unsupported branch gossip topic");
    }
    auto report = std::move(output).str();
    if (notify)
        notify(s, update);
    return report;
}

std::string command(int argc, char **argv, BatchSetup *batch) {
    if (argc == 2 && std::string_view(argv[1]) == "--help")
        return usage;
    auto args = parse(argc, argv);
    ensure(!batch || args.engine.engine.empty(), "Engine access is disabled in batch mode");
    ensure(!batch || !args.peer.enabled(), "peer access is disabled in batch mode");
    return replay(args, batch);
}

std::string diagnostic(const std::exception &e) {
    return std::string("beacon-forks: ") + e.what() + "\n";
}

// The stream is lockstep. A malformed length or truncated frame loses framing
// and terminates the stream. A rejected command never publishes partial output
// and leaves the next command at a known byte boundary.
void run_batch(char *program) {
    BatchSetup setup;
    for (usize i = 0;; ++i) {
        constexpr auto invalid = "invalid batch frame";
        char header[7];
        if (!std::cin.getline(header, sizeof(header))) {
            ensure(std::cin.eof() && !std::cin.bad() && !std::cin.gcount(), invalid);
            return;
        }
        ensure(i < 1024, "too many batch commands");
        ensure(!std::cin.eof(), invalid);
        const std::string_view length(header, static_cast<usize>(std::cin.gcount()) - 1);
        const auto size = number(length, invalid);
        ensure(size && size <= (64u << 10), invalid);
        std::string bytes(size, '\0');
        ensure(bool(std::cin.read(bytes.data(), size)), "truncated batch frame");
        std::string reply;
        int status = 0;
        try {
            std::array<char *, 65> argv{program, bytes.data()};
            int argc = 2;
            for (auto &c : bytes)
                if (!c) {
                    ensure(argc < int(argv.size()), "too many batch arguments");
                    argv[argc++] = &c + 1;
                }
            reply = command(argc, argv.data(), &setup);
        } catch (const std::exception &e) {
            status = 1;
            reply = diagnostic(e);
        }
        // At most 8192 observations with fixed-width hashes and bounded
        // decimal fields. No other history's observations are buffered.
        ensure(reply.size() <= (16u << 20), "oversized batch response");
        std::cout << status << ' ' << reply.size() << '\n' << reply << std::flush;
        ensure(bool(std::cout), "cannot write batch response");
    }
}
} // namespace

int main(int argc, char **argv) {
    try {
        set_threads(4);
        if (argc == 2 && std::string_view(argv[1]) == "--batch")
            run_batch(argv[0]);
        else
            std::cout << command(argc, argv, nullptr);
    } catch (const std::exception &e) {
        std::cerr << diagnostic(e);
        return 1;
    }
}
