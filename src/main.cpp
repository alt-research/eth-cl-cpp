// SPDX-License-Identifier: GPL-3.0-only
#include "cl/node.hpp"
#ifdef CL_NETWORK
#include "cl/light.hpp"
#include "cl/light_binary.hpp"
#include "follow_columns.hpp"
#include <fstream>
#endif
#include <chrono>
#include <iostream>
#include <charconv>
using namespace cl;
static void usage() {
    std::cout << R"(beacon state [options] STATE
beacon blocks [options] STATE BLOCK [BLOCK ...]
beacon slots [options] STATE TARGET_SLOT
beacon follow [options] STATE --source URL [--watch]
beacon engine --execution-endpoint URL --execution-jwt-secret FILE [--state-root HASH STATE]
beacon execution-header --state-root HASH [--history-from SLOT] [--threads N] STATE
beacon execution-target --state-root HASH [--threads N] STATE FORK:FINALITY_UPDATE.ssz
  --config FILE         network config.yaml (default mainnet)
  --hegota-devnet-0     legacy Heze v1.7.0-beta.6 registration format
  --state-root HASH     require a specific starting state root
  --post-block-state FILE  verify pending bid before missed slots in follow
  --target-root HASH    require this final block root before publishing a blocks replay
  --threads N           cryptography and state hashing workers
  --max-gap N           maximum slots per advance (default 8192)
  --by-root             follow finalized ancestry by block root, then replay forward
  --finalized-slot N    stop at a canonical finalized block from the source (--by-root)
  --retry-envelopes     retry missing selected parent envelopes as in --watch
  --retry-root-reads    retry transient Beacon HTTP server errors as in --watch (--by-root)
  --verify-finality     require a signed sync committee finality proof (--by-root, --state-root)
  --finality-source URL  fetch proofs separately from blocks (requires --verify-finality)
  --poll-seconds N      interval between --watch polls (1..3600, default 12)
  --fallback-source URL  additional root-only source for unavailable SSZ (up to 3, --by-root)
  --prefetch-ancestry N  overlap slot hints checked against parent roots (1..8, --by-root)
  --prefetch-envelopes N  concurrent bid envelope reads with --by-root (1..4)
  --prefetch N          concurrent block downloads in follow (1..8, default 1)
  --require-columns FILE  check 64 columns for Fulu blocks and delivered Gloas+ bids with blobs
  --column-dir DIR      read SSZ lists from DIR/SLOT.ssz (blocks, --require-columns)
  --column-indices LIST  comma-separated selection of 64 distinct indices (default 0..63)
  --recover-columns      recover a partial list using one extra request for other indices
  --recover-blobs        recover a partial list from full blobs instead of spare columns
  --columns-from-blobs   derive Gloas+ columns from blobs by versioned hash (--by-root)
  --prefetch-columns N  concurrent column reads with --by-root and --require-columns (1..4)
  --archive-dir DIR     store checked block and envelope SSZ ranges (blocks, follow)
  --payload-dir DIR     verify signed Gloas envelopes DIR/SLOT.ssz
  --execution-endpoint URL --execution-jwt-secret FILE
  --payload-retries N   retry SYNCING or ACCEPTED imports (1..6, disabled by default)
  --bogota-time SEC     require Engine V6 from this execution timestamp
  --update-forkchoice   set EL head after checked replay, safe follows finality
  --forkchoice-timeout-ms N  wait 1..300000 ms for that update (default 45000)
  --out FILE            atomically save the verified SSZ state
  --trace-payloads      print slot, EL height, hash, parent, state, tx count and gas
  --quiet               omit per-block output
)";
}
static u64 decimal(std::string_view arg, const char *error = "invalid numeric argument") {
    u64 n = 0;
    auto parsed = std::from_chars(arg.data(), arg.data() + arg.size(), n);
    ensure(parsed.ec == std::errc{} && parsed.ptr == arg.data() + arg.size(), error);
    return n;
}
#ifdef CL_NETWORK
static Buffer offline_columns(const fs::path &dir, u64 slot) {
    const auto file = dir / (std::to_string(slot) + ".ssz");
    std::ifstream in(file, std::ios::binary | std::ios::ate);
    if (!in)
        throw Invalid("cannot open data column list " + file.string());
    const auto size = in.tellg();
    ensure(size > 0 && size <= (64u << 20), "invalid data column list size");
    Buffer data(static_cast<usize>(size));
    in.seekg(0);
    ensure(bool(in.read(reinterpret_cast<char *>(data.data()), size)), "short data column list");
    return data;
}
static BeaconState mainnet_checkpoint(Spec &network, const fs::path &path, const Root &trusted) {
    auto state = load_state_file(network, path);
    ensure(state.genesis_time == 1606824023 &&
               hex(state.genesis_validators_root) ==
                   "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
           "execution target requires an Ethereum mainnet checkpoint");
    ensure(hash_tree_root(network, state) == trusted, "trusted state root mismatch");
    return state;
}

// Bind an offline EL replay to a separately trusted, post-block CL state.
// This mode never obtains the state root or establishes finality itself.
static void execution_header(const fs::path &checkpoint, const Root &trusted,
                             std::optional<u64> history_from) {
    Spec network;
    auto state = mainnet_checkpoint(network, checkpoint, trusted);
    const auto &h = state.latest_execution_payload_header;
    ensure(network.fork == Fork::Fulu && state.latest_block_header.slot == state.slot &&
               state.latest_block_header.state_root == Root{} && h.block_number &&
               h.block_hash != Root{} && h.parent_hash != Root{} && h.state_root != Root{} &&
               h.receipts_root != Root{} && h.gas_used <= h.gas_limit &&
               h.timestamp == add(state.genesis_time, multiply(state.slot, network.slot_duration_ms) / 1000),
           "expected a Fulu mainnet post-block execution header");
    const auto block = latest_root(network, state, trusted);
    std::string history;
    if (history_from) {
        const auto length = network.slots_per_historical_root;
        ensure(*history_from < state.slot && state.slot - *history_from <= length,
               "requested history outside beacon block root window");
        // A repeated root is a missed slot. The terminal block itself is
        // not in the historical ring until the next process_slot.
        history = ",\"history\":[";
        for (auto slot = *history_from; slot < state.slot; ++slot) {
            const auto &root = state.block_roots.value_at(usize(slot % length));
            ensure(root != Root{}, "missing historical beacon block root");
            if (slot != *history_from)
                history += ',';
            history += '"' + hex(root) + '"';
        }
        history += ']';
    }
    std::cout << "{\"slot\":" << state.slot << ",\"state_root\":\"" << hex(trusted)
              << "\",\"block_root\":\"" << hex(block) << "\",\"number\":\"0x" << std::hex
              << h.block_number << "\",\"hash\":\"" << hex(h.block_hash) << "\",\"parentHash\":\""
              << hex(h.parent_hash) << "\",\"stateRoot\":\"" << hex(h.state_root)
              << "\",\"gasUsed\":\"0x" << h.gas_used << "\",\"receiptsRoot\":\""
              << hex(h.receipts_root) << '"' << history << "}\n";
}

// The archive importer needs a trusted height and hash before it requests
// blocks. Only the finalized execution branch commits to these two fields.
// Never substitute the attested head or a peer-supplied block number.
static void execution_target(const fs::path &checkpoint, const Root &trusted, std::string_view proof) {
    const auto split = proof.find(':');
    ensure(split != proof.npos, "expected FORK:FINALITY_UPDATE.ssz");
    const auto schema = parse_fork(proof.substr(0, split));
    ensure(schema >= Fork::Capella && schema <= Fork::Fulu,
           "execution target needs a Capella through Fulu payload header");
    std::ifstream input(fs::path(proof.substr(split + 1)), std::ios::binary | std::ios::ate);
    const auto size = input.tellg();
    ensure(size > 0 && size <= (64 << 10), "invalid finality update size");
    Buffer raw(static_cast<usize>(size));
    input.seekg(0);
    ensure(input.read(reinterpret_cast<char *>(raw.data()), size) && input.peek() == EOF && !input.bad(),
           "cannot read finality update");
    Spec network;
    auto update = read_light_finality_ssz(network, schema, raw);
    auto state = mainnet_checkpoint(network, checkpoint, trusted);
    using namespace std::chrono;
    const auto ms = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
    ensure(ms >= 0 && u64(ms) / 1000 >= state.genesis_time, "invalid finality clock");
    const auto now = (u64(ms) - state.genesis_time * 1000) / network.slot_duration_ms;
    const auto final = verified_finality(network, state, trusted, schema, update, now);
    const auto &header = update.finalized_header.execution;
    const auto slot = final.beacon.slot;
    ensure(slot > state.slot && network.fork_at(slot / network.slots_per_epoch) >= Fork::Capella &&
               final.beacon.state_root != Root{} && header.block_hash != Root{} && header.block_number &&
               header.timestamp == state.genesis_time + slot * network.slot_duration_ms / 1000,
           "expected a newer finalized mainnet execution payload");
    std::cerr << "verified_finality " << slot << " " << hex(hash_tree_root(network, final.beacon))
              << " signature_slot " << update.signature_slot << " participants "
              << update.sync_aggregate.sync_committee_bits.count() << "\n";
    std::cout << "--height " << header.block_number << " --hash " << hex(header.block_hash) << "\n";
}
#endif
int main(int argc, char *argv[]) {
    std::string where;
    try {
        if (argc < 2) {
            usage();
            return 2;
        }
        std::string mode = argv[1];
        if (mode == "--help") {
            usage();
            return 0;
        }
        if (mode == "--version") {
            std::cout << "eth-cl-cpp 0.1.0\n";
            return 0;
        }
        Options opts;
        unsigned primary_sources = 0;
        bool hegota = false;
        bool selected_columns = false;
        bool recover_columns = false;
        bool recover_blobs = false;
        bool columns_from_blobs = false;
        bool verify_finality = false;
        bool selected_poll = false;
        std::string proof_source;
        fs::path config, post_block, column_setup;
        std::vector<std::string> files;
        std::optional<Root> expected, target_root;
        std::optional<u64> history_from;
        for (int i = 2; i < argc; ++i) {
            std::string flag = argv[i];
            if (mode == "execution-target" && flag.starts_with("-"))
                ensure(flag == "--threads" || flag == "--state-root",
                       "execution-target accepts only --state-root and --threads");
            if (mode == "execution-header" && flag.starts_with("-"))
                ensure(flag == "--threads" || flag == "--state-root" || flag == "--history-from",
                       "execution-header accepts only --state-root, --history-from and --threads");
            auto value = [&]() {
                ensure(++i < argc, "missing option value");
                return std::string(argv[i]);
            };
            if (flag == "--history-from") {
                ensure(mode == "execution-header" && !history_from,
                       "expected one --history-from in execution-header");
                history_from = decimal(value(), "invalid history slot");
            } else if (flag == "--config")
                config = value();
            else if (flag == "--hegota-devnet-0")
                hegota = true;
            else if (flag == "--threads") {
                auto n = decimal(value());
                ensure(n <= 256, "too many threads");
                set_threads(unsigned(n));
            } else if (flag == "--state-root") {
                ensure(!expected, "duplicate state root");
                auto b = unhex(value());
                ensure(b.size() == 32, "invalid state root");
                expected = chunk(b);
            } else if (flag == "--post-block-state") {
                ensure(mode == "follow" && post_block.empty(),
                       "expected one --post-block-state in follow");
                post_block = value();
                ensure(!post_block.empty(), "empty post-block state path");
            } else if (flag == "--target-root") {
                ensure(mode == "blocks" && !target_root, "expected one --target-root in blocks");
                auto b = unhex(value());
                ensure(b.size() == 32, "invalid target root");
                target_root = chunk(b);
            } else if (flag == "--max-gap")
                opts.max_gap = decimal(value());
            else if (flag == "--by-root") {
                ensure(mode == "follow" && !opts.by_root, "expected one --by-root in follow");
                opts.by_root = true;
            } else if (flag == "--finalized-slot") {
                ensure(mode == "follow" && !opts.finalized_slot, "expected one --finalized-slot in follow");
                opts.finalized_slot = decimal(value(), "invalid --finalized-slot");
            } else if (flag == "--retry-envelopes") {
                ensure(mode == "follow" && !opts.retry_envelopes,
                       "expected one --retry-envelopes in follow");
                opts.retry_envelopes = true;
            } else if (flag == "--retry-root-reads") {
                ensure(mode == "follow" && !opts.retry_root_reads,
                       "expected one --retry-root-reads in follow");
                opts.retry_root_reads = true;
            } else if (flag == "--verify-finality") {
                ensure(mode == "follow" && !verify_finality, "expected one --verify-finality in follow");
                verify_finality = true;
            } else if (flag == "--finality-source") {
                ensure(mode == "follow" && proof_source.empty(), "expected one --finality-source in follow");
                proof_source = value();
                ensure(!proof_source.empty(), "empty finality source");
            } else if (flag == "--prefetch-ancestry") {
                ensure(mode == "follow" && !opts.ancestry_prefetch,
                       "expected one --prefetch-ancestry in follow");
                auto n = decimal(value());
                ensure(n && n <= Options::max_prefetch, "prefetch-ancestry must be 1..8");
                opts.ancestry_prefetch = n;
            } else if (flag == "--prefetch-envelopes") {
                ensure(mode == "follow" && !opts.envelope_prefetch,
                       "expected one --prefetch-envelopes in follow");
                auto n = decimal(value());
                ensure(n && n <= Options::max_envelope_prefetch, "prefetch-envelopes must be 1..4");
                opts.envelope_prefetch = n;
            } else if (flag == "--column-indices") {
                ensure((mode == "blocks" || mode == "follow") && !selected_columns,
                       "expected one --column-indices in blocks or follow");
                opts.column_indices = parse_column_indices(value());
                selected_columns = true;
            } else if (flag == "--recover-columns") {
                ensure(mode == "follow" && !recover_columns, "expected one --recover-columns in follow");
                recover_columns = true;
            } else if (flag == "--recover-blobs") {
                ensure(mode == "follow" && !recover_blobs, "expected one --recover-blobs in follow");
                recover_blobs = true;
            } else if (flag == "--columns-from-blobs") {
                ensure(mode == "follow" && !columns_from_blobs, "expected one --columns-from-blobs in follow");
                columns_from_blobs = true;
            } else if (flag == "--prefetch-columns") {
                ensure(mode == "follow" && !opts.column_prefetch,
                       "expected one --prefetch-columns in follow");
                const auto error = "prefetch-columns must be 1..4";
                ensure(i + 1 < argc, error);
                auto n = decimal(value(), error);
                ensure(n && n <= Options::max_column_prefetch, error);
                opts.column_prefetch = n;
            } else if (flag == "--prefetch") {
                ensure(mode == "follow" && !opts.prefetch, "expected one --prefetch in follow");
                auto n = decimal(value());
                ensure(n && n <= Options::max_prefetch, "prefetch must be 1..8");
                opts.prefetch = n;
            } else if (flag == "--require-columns") {
                ensure((mode == "blocks" || mode == "follow") && column_setup.empty(),
                       "expected one --require-columns in blocks or follow");
                column_setup = value();
                ensure(!column_setup.empty(), "empty KZG setup path");
            } else if (flag == "--column-dir") {
                ensure(mode == "blocks" && opts.column_dir.empty(), "expected one --column-dir in blocks");
                opts.column_dir = value();
                ensure(!opts.column_dir.empty(), "empty column directory");
            } else if (flag == "--out")
                opts.output = value();
            else if (flag == "--archive-dir") {
                ensure((mode == "blocks" || mode == "follow") && opts.archive_dir.empty(),
                       "expected one --archive-dir in blocks or follow");
                opts.archive_dir = value();
                ensure(!opts.archive_dir.empty(), "empty archive directory");
            } else if (flag == "--payload-dir")
                opts.envelopes = value();
            else if (flag == "--source") {
                ++primary_sources;
                opts.source = value();
            } else if (flag == "--fallback-source") {
                ensure(mode == "follow" && opts.fallback_sources.size() < Options::max_fallback_sources,
                       "expected up to three --fallback-source URLs in follow");
                opts.fallback_sources.push_back(value());
            } else if (flag == "--watch")
                opts.watch = true;
            else if (flag == "--poll-seconds") {
                ensure(mode == "follow" && !selected_poll, "expected one --poll-seconds in follow");
                selected_poll = true;
                opts.poll_seconds = decimal(value());
                ensure(opts.poll_seconds && opts.poll_seconds <= 3600, "poll-seconds must be 1..3600");
            } else if (flag == "--execution-endpoint")
                opts.engine = value();
            else if (flag == "--execution-jwt-secret")
                opts.secret = value();
            else if (flag == "--payload-retries") {
                ensure(!opts.payload_retries, "duplicate --payload-retries");
                auto n = decimal(value());
                ensure(n && n <= Options::max_payload_retries, "payload-retries must be 1..6");
                opts.payload_retries = unsigned(n);
            } else if (flag == "--forkchoice-timeout-ms") {
                ensure(!opts.forkchoice_timeout_ms, "duplicate --forkchoice-timeout-ms");
                auto n = decimal(value());
                ensure(n && n <= Options::max_forkchoice_timeout_ms,
                       "forkchoice-timeout-ms must be 1..300000");
                opts.forkchoice_timeout_ms = unsigned(n);
            } else if (flag == "--bogota-time") {
                ensure(!opts.bogota_time, "duplicate Bogota activation");
                opts.bogota_time = decimal(value());
            } else if (flag == "--update-forkchoice")
                opts.update_forkchoice = true;
            else if (flag == "--trace-payloads")
                opts.trace_payloads = true;
            else if (flag == "--quiet")
                opts.quiet = true;
            else if (flag.starts_with("-"))
                throw Invalid("unknown option");
            else
                files.push_back(flag);
        }
        ensure(opts.fallback_sources.empty() || primary_sources == 1,
               "--fallback-source requires one --source");
        ensure(proof_source.empty() || verify_finality, "--finality-source requires --verify-finality");
        ensure(!selected_poll || opts.watch, "--poll-seconds requires --watch");
        ensure(!opts.retry_root_reads || opts.by_root, "--retry-root-reads requires --by-root");
        ensure(!opts.finalized_slot || (expected && opts.by_root && !opts.watch && !verify_finality &&
                                         primary_sources == 1),
               "--finalized-slot requires one --source, --state-root, --by-root and no watch or proof");
        ensure(!verify_finality || (expected && opts.by_root && primary_sources == 1 && post_block.empty()),
               "--verify-finality requires --by-root, --state-root, one --source and a post-block anchor");
        ensure(!opts.payload_retries || ((mode == "blocks" || mode == "follow") &&
                                         !opts.engine.empty() && expected.has_value()),
               "payload retries require blocks or follow, an Engine endpoint and --state-root");
        ensure(!opts.forkchoice_timeout_ms || opts.update_forkchoice,
               "--forkchoice-timeout-ms requires --update-forkchoice");
#ifdef CL_NETWORK
        if (mode == "execution-header") {
            where = mode;
            ensure(files.size() == 1 && expected && *expected != Root{},
                   "execution-header requires --state-root and one checkpoint");
            execution_header(files[0], *expected, history_from);
            return 0;
        }
        if (mode == "execution-target") {
            where = mode;
            ensure(files.size() == 2 && expected && *expected != Root{},
                   "execution-target requires --state-root, a checkpoint and FORK:FINALITY_UPDATE.ssz");
            execution_target(files[0], *expected, files[1]);
            return 0;
        }
        if (verify_finality)
            opts.read_finality = finality_reader(opts.source, proof_source);
        if (!opts.fallback_sources.empty())
            checked_follow_sources(opts);
        ensure(!opts.bogota_time || ((mode == "blocks" || mode == "follow") && !opts.engine.empty()),
               "Bogota activation requires an execution endpoint and replay");
        ensure(!opts.update_forkchoice || ((mode == "blocks" || mode == "follow") &&
                                           !opts.engine.empty() && expected.has_value()),
               "fork choice updates require blocks or follow, an Engine endpoint and --state-root");
        if (mode == "engine") {
            where = "engine";
            ensure(!opts.engine.empty() && !opts.secret.empty() && opts.source.empty() &&
                       opts.output.empty() && opts.envelopes.empty() && !opts.watch &&
                       !opts.trace_payloads && !hegota,
                   "engine requires an endpoint and a JWT secret");
            if (files.empty() && !expected && config.empty()) {
                engine_client(opts, true);
                return 0;
            }
            ensure(files.size() == 1 && expected,
                   "engine checkpoint requires one state and --state-root");
            Spec s;
            auto state = [&] {
                try {
                    if (!config.empty())
                        s = read_network(text(config));
                    return load_state_file(s, files.front());
                } catch (const std::exception &) {
                    throw Invalid("cannot load Engine checkpoint or configuration");
                }
            }();
            ensure(hash_tree_root(s, state) == *expected, "trusted state root mismatch");
            check_engine_checkpoint(opts, s, state.latest_execution_payload_header);
            return 0;
        }
#endif
        ensure(!opts.trace_payloads || mode == "blocks" || mode == "follow",
               "payload tracing requires blocks or follow");
        ensure((mode == "state" && files.size() == 1) || (mode == "slots" && files.size() == 2) ||
                   (mode == "blocks" && files.size() > 1) || (mode == "follow" && files.size() == 1),
               "see beacon --help for usage");
        ensure(!opts.ancestry_prefetch || opts.by_root, "--prefetch-ancestry requires --by-root");
        ensure(!selected_columns || !column_setup.empty(),
               "--column-indices requires --require-columns");
        ensure(mode != "blocks" || opts.column_dir.empty() == column_setup.empty(),
               "blocks requires both --column-dir and --require-columns");
        ensure(!recover_columns || !column_setup.empty(),
               "--recover-columns requires --require-columns");
        ensure(!recover_blobs || (!column_setup.empty() && !recover_columns),
               "--recover-blobs requires --require-columns without --recover-columns");
        ensure(!columns_from_blobs || (opts.by_root && !column_setup.empty() && !opts.column_prefetch &&
                                        !recover_columns && !recover_blobs),
               "--columns-from-blobs requires --by-root and --require-columns without column prefetch or recovery");
        ensure(!opts.envelope_prefetch || opts.by_root, "--prefetch-envelopes requires --by-root");
        ensure(!opts.column_prefetch || (opts.by_root && !column_setup.empty()),
               "--prefetch-columns requires --by-root and --require-columns");
        ensure(!opts.by_root || !opts.prefetch, "--prefetch cannot be used with --by-root");
        ensure((mode == "follow") == !opts.source.empty() && (!opts.watch || mode == "follow"),
               "invalid source or watch option");
        ensure(opts.engine.empty() == opts.secret.empty(), "supply both engine URL and JWT secret");
        ensure((mode == "blocks" || mode == "follow") || (opts.envelopes.empty() && opts.engine.empty()),
               "execution options require blocks or follow");
        ensure(opts.envelopes.empty() || mode == "blocks", "follow uses the remote envelope endpoint");
        ensure(opts.output.extension() != ".ssz_snappy", "output is uncompressed SSZ");
        Spec s = config.empty() ? Spec{} : read_network(text(config));
        if (hegota)
            enable_hegota_devnet_0(s);
        where = files[0];
        auto start = std::chrono::steady_clock::now();
        auto state = load_state_file(s, where);
        if (!post_block.empty()) {
            ensure(expected.has_value(), "--post-block-state requires --state-root");
            opts.resume_after = state.slot;
            expected = restore_post_block(s, state, *expected, post_block, opts.max_gap);
        }
        Chain chain(s, state, opts);
        if (expected)
            ensure(chain.root == *expected, "trusted state root mismatch");
        auto loaded = std::chrono::steady_clock::now();
#ifdef CL_NETWORK
        if (!column_setup.empty()) {
            ensure(s.has(Fork::Fulu) && s.number_of_columns == 128,
                   "--require-columns needs a Fulu or later checkpoint with 128 columns");
            if (mode == "blocks") {
                ensure(fs::is_directory(opts.column_dir), "expected column directory");
                ensure(!s.has(Fork::Gloas) || !opts.envelopes.empty(),
                       "Gloas column verification requires --payload-dir");
                chain.fetch_columns = [&](u64 slot, const Root &) {
                    return offline_columns(opts.column_dir, slot);
                };
            }
            auto kzg = std::make_shared<Kzg>(column_setup);
            if (columns_from_blobs) {
                ensure(s.has(Fork::Gloas), "--columns-from-blobs requires a Gloas or later checkpoint");
                chain.check_columns = derive_columns(opts.source, kzg, opts.column_indices);
            } else {
                chain.check_columns = require_columns(chain.fetch_columns, kzg, opts.column_indices,
                    recover_columns || recover_blobs ? opts.source : std::string{}, recover_blobs);
            }
        }
        if (!opts.engine.empty())
            chain.execute = engine_client(opts, false, opts.update_forkchoice ? &chain.notify : nullptr);
        if (mode == "follow")
            follow(chain, opts);
#else
        ensure(mode != "follow" && opts.engine.empty() && column_setup.empty(),
               "build with networking enabled");
#endif
        if (mode == "blocks") {
            for (usize i = 1; i < files.size(); ++i) {
                where = files[i];
                chain.apply(read_file(where));
            }
        }
        if (mode == "slots") {
            auto target = decimal(files[1]);
            ensure(target > state.slot && target - state.slot <= opts.max_gap,
                   "target outside slot range");
            chain.step.process_slots(target);
            chain.root = chain.step.state_root();
            chain.head = latest_root(chain.step.s, state, chain.root);
        }
        if (target_root)
            ensure(chain.head == *target_root, "trusted target block root mismatch");
        chain.finish();
        if (mode != "follow") {
            // Offline replay has settled the last signatures and envelopes.
            // Release the point, registry and committee caches before streaming
            // the checkpoint. The follower still needs its caches.
            if (!opts.output.empty()) {
                chain.step.forget();
                chain.step.shared = Shared{};
            }
            chain.persist();
        }
        auto elapsed = [](auto a, auto b) { return std::chrono::duration<double>(b - a).count(); };
        std::cout << "slot " << state.slot << " fork " << names[usize(chain.step.s.fork)]
                  << " validators " << state.validators.size() << "\nstate_root " << hex(chain.root)
                  << "\nblock_root " << hex(chain.head) << "\nfinalized_epoch "
                  << state.finalized_checkpoint.epoch << " finalized_root "
                  << hex(state.finalized_checkpoint.root) << "\nblocks " << chain.blocks << " envelopes "
                  << chain.verified_envelopes << " engine " << (chain.execute ? "enabled" : "unchecked")
                  << "\nload_s " << elapsed(start, loaded) << " process_s "
                  << elapsed(loaded, std::chrono::steady_clock::now()) << "\n";
        if (mode == "state" && chain.step.s.has(Fork::Gloas))
            std::cout << "latest_block_hash " << hex(state.latest_block_hash) << "\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "beacon " << where << ": " << error.what() << "\n";
        return 1;
    }
}
