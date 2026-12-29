// SPDX-License-Identifier: GPL-3.0-only
#include "cl/build_payload.hpp"
#include "cl/execution.hpp"
#include "cl/self_build.hpp"
#include "cl/publish.hpp"
#include <charconv>
#include <fstream>
#include <iostream>
#include <set>

using namespace cl;
namespace {
template <usize N> Bytes<N> parse(std::string_view value) {
    auto data = unhex(value);
    ensure(data.size() == N, "bad hex field length");
    Bytes<N> out;
    std::copy(data.begin(), data.end(), out.begin());
    return out;
}
u64 number(std::string_view arg) {
    u64 n = 0;
    auto r = std::from_chars(arg.begin(), arg.end(), n);
    ensure(r.ec == std::errc{} && r.ptr == arg.end(), "invalid numeric argument");
    return n;
}
void usage() {
    std::cout << R"(build-payload --config FILE --state-root HASH --slot N --fee-recipient ADDRESS
  --target-gas-limit N --bogota-time SEC --execution-endpoint URL --execution-jwt-secret FILE
  [--parent-envelope FILE | --empty-parent] [--parent-number N --parent-gas-limit N]
  [--safe-hash HASH] [--finalized-hash HASH] [--include TXFILE ...] [--kzg-setup FILE]
  [--bid-out FILE [--zero-bid-recipient]] [--request-out FILE] STATE
Requests a local unsigned build and selects the given execution parent via fork choice.
Parent height and gas limit are required unless a checked parent envelope supplies them.
--bid-out creates a new self-build SignedExecutionPayloadBid SSZ file only after VALID.
--request-out creates the corresponding NewPayloadRequest SSZ file before the bid.
--zero-bid-recipient clears the unpaid bid's address, leaving the EL recipient unchanged.
)";
}
} // namespace
int main(int argc, char *argv[]) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            usage();
            return 0;
        }
        Options opts;
        PayloadBuild a{};
        std::optional<Root> trusted;
        fs::path checkpoint, config, envelope, setup, bid_out, request_out;
        auto recipient = SelfBuildRecipient::Payload;
        bool empty = false;
        usize remaining = 8192;
        std::set<std::string_view> seen;
        for (int i = 1; i < argc; ++i) {
            std::string_view flag = argv[i];
            auto value = [&] {
                ensure(++i < argc && argv[i][0], "missing option value");
                return argv[i];
            };
            ensure(flag == "--include" || seen.insert(flag).second, "duplicate option");
            if (flag == "--config")
                config = value();
            else if (flag == "--state-root")
                trusted = parse<32>(value());
            else if (flag == "--slot")
                a.slot = number(value());
            else if (flag == "--fee-recipient")
                a.fee_recipient = parse<20>(value());
            else if (flag == "--target-gas-limit")
                a.target_gas_limit = number(value());
            else if (flag == "--parent-number")
                a.parent_number = number(value());
            else if (flag == "--parent-gas-limit")
                a.parent_gas_limit = number(value());
            else if (flag == "--parent-envelope")
                envelope = value();
            else if (flag == "--empty-parent")
                empty = true;
            else if (flag == "--safe-hash")
                a.safe = parse<32>(value());
            else if (flag == "--finalized-hash")
                a.finalized = parse<32>(value());
            else if (flag == "--execution-endpoint")
                opts.engine = value();
            else if (flag == "--execution-jwt-secret")
                opts.secret = value();
            else if (flag == "--bogota-time")
                opts.bogota_time = number(value());
            else if (flag == "--kzg-setup")
                setup = value();
            else if (flag == "--bid-out")
                bid_out = value();
            else if (flag == "--request-out")
                request_out = value();
            else if (flag == "--zero-bid-recipient")
                recipient = SelfBuildRecipient::Zero;
            else if (flag == "--include") {
                std::ifstream file(value(), std::ios::binary | std::ios::ate);
                auto size = file.tellg();
                ensure(size > 0 && usize(size) <= remaining, "invalid inclusion transaction size");
                auto &tx = a.inclusion_list.emplace_back(usize(size));
                ensure(bool(file.seekg(0).read(reinterpret_cast<char *>(tx.data()), size)),
                       "cannot read inclusion transaction");
                remaining -= tx.size();
            } else {
                ensure(!flag.starts_with("-") && checkpoint.empty(), "unknown argument");
                checkpoint = flag;
            }
        }
        ensure(!config.empty() && !checkpoint.empty() && trusted && a.slot &&
                   seen.contains("--fee-recipient") && a.target_gas_limit && !opts.engine.empty() &&
                   !opts.secret.empty() && opts.bogota_time,
               "see build-payload --help");
        ensure(!bid_out.empty() || recipient == SelfBuildRecipient::Payload,
               "--zero-bid-recipient requires --bid-out");
        ensure(bid_out.empty() || !fs::exists(fs::symlink_status(bid_out)), "bid output already exists");
        ensure(request_out.empty() || !fs::exists(fs::symlink_status(request_out)),
               "request output already exists");
        ensure(request_out.empty() || bid_out.empty() ||
                   fs::weakly_canonical(fs::absolute(request_out)) !=
                       fs::weakly_canonical(fs::absolute(bid_out)),
               "request and bid outputs must be distinct");
        auto spec = read_network(text(config));
        auto state = load_state(spec, read_file(checkpoint));
        Chain chain(spec, state, opts);
        auto &step = chain.step;
        ensure(chain.root == *trusted, "trusted state root mismatch");
        ensure(spec.has(Fork::Gloas) && state.slot == state.latest_block_header.slot &&
                   a.slot > state.slot && a.slot - state.slot <= opts.max_gap,
               "expected a post-block Gloas or later anchor and a later proposal slot");
        const bool pending =
            state.slot && state.latest_execution_payload_bid.block_hash != state.latest_block_hash;
        ensure((!envelope.empty() || empty) == pending && !(empty && !envelope.empty()),
               "choose exactly one parent variant for a pending bid");
        std::optional<NewPayloadRequest> parent;
        if (!envelope.empty()) {
            ensure(!seen.contains("--parent-gas-limit") && !seen.contains("--parent-number"),
                   "full parent supplies execution height and gas limit");
            parent = verify_envelope(
                step, decode<SignedExecutionPayloadEnvelope>(spec, read_file(envelope)), chain.head);
            ensure(execution_hash(spec, *parent) == parent->execution_payload.block_hash,
                   "wrong parent execution hash");
            a.parent_gas_limit = parent->execution_payload.gas_limit;
            a.parent_number = parent->execution_payload.block_number;
        } else
            ensure(seen.contains("--parent-number") && a.parent_gas_limit,
                   "supply the execution parent height and gas limit");
        step.process_slots(a.slot);
        std::optional<BeaconState> proposal;
        if (!bid_out.empty() || !request_out.empty())
            proposal.emplace(state);
        if (parent) {
            step.apply_parent_execution_payload(parent->execution_requests);
            step.settle();
        }
        step.process_expected_withdrawals();
        a.withdrawals = state.payload_expected_withdrawals;
        a.head = state.latest_block_hash;
        a.parent_beacon_root = hash_tree_root(step.s, state.latest_block_header);
        ensure(a.parent_beacon_root == chain.head, "unexpected proposal parent");
        a.timestamp = step.time_at(a.slot);
        a.prev_randao = step.randao_mix(step.current_epoch());
        std::optional<Kzg> kzg;
        if (!setup.empty())
            kzg.emplace(setup);
        auto result = build_payload(opts, step.s, a, kzg ? &*kzg : nullptr);
        if (proposal) {
            auto bid = self_build_bid(step.s, std::move(*proposal), chain.head,
                                      parent ? parent->execution_requests : ExecutionRequests{},
                                      result.request, result.commitments, recipient);
            if (!request_out.empty())
                publish(request_out, encode(step.s, result.request));
            if (!bid_out.empty()) {
                auto root = hash_tree_root(step.s, bid);
                publish(bid_out, encode(step.s, bid));
                std::cout << "signed_bid_root " << hex(root) << "\n";
            }
        }
        auto &p = result.request.execution_payload;
        std::cout << "slot " << p.slot_number << " number " << p.block_number << " gas_limit "
                  << p.gas_limit << "\nparent_hash " << hex(p.parent_hash) << "\nblock_hash "
                  << hex(p.block_hash) << "\npayload_root " << hex(hash_tree_root(step.s, p))
                  << "\nexecution_requests_root "
                  << hex(hash_tree_root(step.s, result.request.execution_requests)) << "\ntransactions "
                  << p.transactions.size() << " withdrawals " << p.withdrawals.size() << " blobs "
                  << result.commitments.size() << "\nnewPayloadV6 VALID\n";
    } catch (const std::exception &e) {
        std::cerr << "build-payload " << e.what() << "\n";
        return 1;
    }
}
