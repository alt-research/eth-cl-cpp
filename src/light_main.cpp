// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/light.hpp"
#include "cl/light_json.hpp"
#include "light_sync.hpp"
#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <memory>
#ifdef __linux__
#include <sched.h>
#endif

using namespace cl;
static Root root_arg(std::string_view text) {
    auto bytes = unhex(text);
    ensure(bytes.size() == 32, "expected a 32-byte root");
    return chunk(bytes);
}
static std::pair<Fork, Buffer> input(std::string_view arg) {
    auto split = arg.find(':');
    ensure(split != arg.npos, "supply FORK:FILE for each SSZ object");
    auto fork = parse_fork(arg.substr(0, split));
    return {fork, read_file(arg.substr(split + 1))};
}
// Like the Ethrex file driver, read directly into the parser's input.
// Keep the response cap and measure and read through the same descriptor.
static std::string contents(const fs::path &path, usize limit) {
    auto close = [](std::FILE *file) { std::fclose(file); };
#ifdef _WIN32
    std::unique_ptr<std::FILE, decltype(close)> file(_wfopen(path.c_str(), L"rb"));
#else
    std::unique_ptr<std::FILE, decltype(close)> file(std::fopen(path.c_str(), "rb"));
#endif
    if (!file)
        throw std::runtime_error("cannot open " + path.string());
    ensure(std::fseek(file.get(), 0, SEEK_END) == 0, "cannot seek light client input");
    const auto n = std::ftell(file.get());
    ensure(n > 0 && usize(n) <= limit, "invalid light client input size");
    ensure(std::fseek(file.get(), 0, SEEK_SET) == 0, "cannot rewind light client input");
    std::string raw(usize(n), '\0');
    ensure(std::fread(raw.data(), 1, raw.size(), file.get()) == raw.size(), "short light client input");
    return raw;
}
static std::string response(const fs::path &path) {
    return contents(path, max_light_json_bytes);
}
// The store owns the authenticated committee. Release the decoded bootstrap
// and its second copy of the keys before allocating any update buffers.
static LightStore open_store(const Spec &s, const Root &genesis, const Root &trusted, u64 now,
                             bool json, std::string_view file) {
    auto [fork, bootstrap] = [&] {
        if (json)
            return read_light_bootstrap_json(s, response(file));
        auto [schema, data] = input(file);
        return std::pair{schema, decode<LightClientBootstrap>(s.at(schema), data)};
    }();
    const auto slot = bootstrap.header.beacon.slot;
    ensure(now >= slot, "bootstrap is in the future");
    if (json)
        ensure(fork == s.fork_at(slot / s.slots_per_epoch), "wrong bootstrap version");
    return LightStore(s.at(fork), genesis, trusted, bootstrap);
}
static LightHeads local(const Spec &s, const Root &genesis, const Root &trusted, u64 now, bool json,
                        std::span<const std::string_view> files) {
    auto store = open_store(s, genesis, trusted, now, json, files.front());
    for (usize i = 1; i < files.size(); ++i) {
        if (json) {
            std::optional<u64> previous;
            for (const auto &[schema, update] : read_light_updates_json(s, response(files[i]))) {
                const auto epoch = update.attested_header.beacon.slot / s.slots_per_epoch;
                ensure(schema == s.fork_at(epoch), "wrong update version");
                const auto period = epoch / s.epochs_per_sync_committee_period;
                ensure(!previous || period == *previous + 1, "nonconsecutive light client updates");
                previous = period;
                store.apply(schema, update, now);
            }
            continue;
        }
        auto [schema, raw] = input(files[i]);
        store.apply(schema, decode<LightClientUpdate>(s.at(schema), raw), now);
    }
    return {store.finalized(), store.optimistic()};
}
int main(int argc, char *argv[]) {
    std::vector<std::string_view> options(argv + 1, argv + argc);
    auto args = std::span<const std::string_view>(options);
    auto mode = args.empty() ? std::string_view{} : args.front();
#ifdef CL_LIGHT_OFFLINE
    constexpr bool remote = false;
#else
    const bool binary = mode == "--ssz-source";
    const bool native = mode == "--peer-enr";
    const bool stream = native || mode == "--stream-socket";
    const bool remote = stream || binary || mode == "--source";
#endif
    const bool json = mode == "--beacon-json";
    if (mode == "--help" || args.size() < (remote || json ? 6u : 5u)) {
        std::fputs(
               "light CONFIG GENESIS_VALIDATORS_ROOT TRUSTED_BLOCK_ROOT CURRENT_SLOT "
               "FORK:BOOTSTRAP [FORK:UPDATE ...]\n"
               "light --beacon-json CONFIG GENESIS_VALIDATORS_ROOT TRUSTED_BLOCK_ROOT CURRENT_SLOT "
#ifdef CL_LIGHT_OFFLINE
               "BOOTSTRAP.json [UPDATE.json ...]\n",
#else
               "BOOTSTRAP.json [UPDATE.json ...]\n"
               "light (--source URL | --ssz-source URL) [--polls N] [--out NEW_FILE]\n"
               "      CONFIG GENESIS_VALIDATORS_ROOT "
               "TRUSTED_BLOCK_ROOT CURRENT_SLOT [ACTION ...]\n"
               "  --polls runs 1..1000000 automatic rounds one slot apart and prints changed heads.\n"
               "  --out creates an uncompressed SSZ state at the verified finalized header.\n"
               "light --stream-socket PATH [--light-peer PATH]... [--timeout-ms N] [--max-bytes N]\n"
               "      CONFIG GENESIS_VALIDATORS_ROOT TRUSTED_BLOCK_ROOT CURRENT_SLOT [ACTION ...]\n"
               "  Add up to seven fallback sockets. Retries share a 64 MiB SSZ limit.\n"
               "light --peer-enr ENR --genesis-block-root ROOT [--allow-loopback]\n"
               "      [--timeout-ms N] [--max-bytes N]\n"
               "      CONFIG GENESIS_VALIDATORS_ROOT TRUSTED_BLOCK_ROOT CURRENT_SLOT [ACTION ...]\n"
               "  Dial one signed TCP peer with Noise and Yamux or Mplex. --allow-loopback restricts\n"
               "  the endpoint to 127.0.0.1 or ::1.\n"
               "  Default: sync committee periods, finality and optimistic updates.\n"
               "  ACTION: updates:START_PERIOD:COUNT, finality, optimistic or bootstrap alone.\n",
#endif
               stdout);
        return mode == "--help" && args.size() == 1 ? 0 : 2;
    }
    try {
#if defined(__linux__) && defined(CPU_COUNT)
        // hardware_concurrency may report the entire host inside a cpuset.
        // Limit the verification pool without changing the caller's mask.
        cpu_set_t allowed{};
        if (sched_getaffinity(0, sizeof(allowed), &allowed) == 0) {
            const auto count = CPU_COUNT(&allowed);
            if (count > 0 && count < 16)
                set_threads(unsigned(count));
        }
#endif
#ifdef CL_LIGHT_OFFLINE
        if (json)
            args = args.subspan(1);
#else
        std::string url;
        LightStreamOptions sockets;
        ensure(!stream || !args[1].starts_with("--"), "expected light peer after stream mode");
        if (native)
            sockets.peer_enr = args[1];
        else if (remote)
            url = args[1];
        args = args.subspan(remote ? 2 : json ? 1 : 0);
        fs::path output;
        u64 timeout_ms = 30000;
        bool has_timeout = false;
        while (stream && args.front().starts_with("--")) {
            if (args.front() == "--allow-loopback") {
                ensure(native, "--allow-loopback requires --peer-enr");
                ensure(!sockets.allow_loopback, "duplicate --allow-loopback");
                ensure(args.size() >= 5, "expected light client network arguments");
                sockets.allow_loopback = true;
                args = args.subspan(1);
                continue;
            }
            ensure(args.size() >= 6, "expected light client option value and network arguments");
            auto option = args[0], token = args[1];
            if (option == "--genesis-block-root") {
                ensure(native, "--genesis-block-root requires --peer-enr");
                ensure(!sockets.genesis_block, "duplicate --genesis-block-root");
                sockets.genesis_block = root_arg(token);
            } else if (option == "--light-peer") {
                ensure(!native, "--light-peer requires --stream-socket");
                ensure(sockets.peers.size() < LightStreamOptions::max_extra_peers,
                       "too many light peers");
                sockets.peers.emplace_back(token);
            } else if (option == "--timeout-ms" || option == "--max-bytes") {
                auto end = token.data() + token.size();
                u64 value = 0;
                auto result = std::from_chars(token.data(), end, value);
                bool valid = result.ec == std::errc{} && result.ptr == end;
                if (option == "--timeout-ms") {
                    ensure(!has_timeout, "duplicate stream timeout");
                    ensure(valid, "invalid stream timeout");
                    has_timeout = true;
                    timeout_ms = value;
                } else {
                    ensure(!sockets.max_bytes, "duplicate light byte limit");
                    ensure(valid && value && value <= LightStreamOptions::byte_limit,
                           "invalid light byte limit");
                    sockets.max_bytes = value;
                }
            } else
                throw Invalid("unexpected light client option");
            args = args.subspan(2);
        }
        u64 polls = 0;
        while (remote && !stream && args.front().starts_with("--")) {
            ensure(args.size() >= 6 && !args[1].empty(), "expected option value and network arguments");
            if (args[0] == "--out") {
                ensure(output.empty(), "duplicate --out");
                output = args[1];
                ensure(output.extension() != ".ssz_snappy", "checkpoint is uncompressed SSZ");
                ensure(!fs::exists(fs::symlink_status(output)), "checkpoint output already exists");
            } else if (args[0] == "--polls") {
                ensure(!polls, "duplicate --polls");
                auto end = args[1].data() + args[1].size();
                auto result = std::from_chars(args[1].data(), end, polls);
                ensure(result.ec == std::errc{} && result.ptr == end && polls && polls <= 1000000,
                       "expected 1..1000000 polls");
            } else
                throw Invalid("unexpected light client option");
            args = args.subspan(2);
        }
        ensure(!polls || args.size() == 4, "--polls requires automatic sync");
#endif
        ensure(!args.front().starts_with("--"), "unexpected light client option");
#if defined(CL_FIXTURE_AUDIT) || defined(_WIN32)
        Spec s = read_network(text(args[0]));
#else
        const fs::path config(args[0]);
        Spec s = read_network(config.extension() == ".ssz_snappy" ? text(config)
                                                                  : contents(config, UINT32_MAX));
#endif
        auto genesis = root_arg(args[1]), trusted = root_arg(args[2]);
        u64 now = 0;
        auto slot = args[3];
        auto result = std::from_chars(slot.data(), slot.data() + slot.size(), now);
        ensure(result.ec == std::errc{} && result.ptr == slot.data() + slot.size(),
               "invalid current slot");
        auto fork_at = [&](u64 at) { return s.fork_at(at / s.slots_per_epoch); };
        auto print = [&](const char *type, const LightHead &h) {
            std::fprintf(stdout, "%s slot %" PRIu64 " block_root %s state_root %s", type, h.beacon.slot,
                         hex(hash_tree_root(s, h.beacon)).c_str(), hex(h.beacon.state_root).c_str());
            if ((json || remote) && fork_at(h.beacon.slot) >= Fork::Capella)
                std::fprintf(stdout, " %s %s", fork_at(h.beacon.slot) >= Fork::Gloas ? "execution_hash"
                                                                                     : "execution_root",
                             hex(h.execution).c_str());
            std::fputc('\n', stdout);
        };
        auto report = [&](const LightHeads &heads) {
            print("finalized", heads.finalized);
            print("optimistic", heads.optimistic);
            std::fflush(stdout);
        };
#ifndef CL_LIGHT_OFFLINE
        if (polls)
            poll_light(s, genesis, trusted, now, url, binary, polls, output, report);
        else if (stream)
            report(sync_light_stream(s, genesis, trusted, now, url, timeout_ms, args.subspan(4), sockets));
        else if (remote)
            report(sync_light(s, genesis, trusted, now, url, binary, args.subspan(4), output));
        else
#endif
            report(local(s, genesis, trusted, now, json, args.subspan(4)));
        return 0;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "light: %s\n", e.what());
        return 1;
    }
}
