// SPDX-License-Identifier: GPL-3.0-only
// Recover the candidate from execution inputs only, then compare the entire
// signed wire object and replay the public branch independently.
#include "cl/execution.hpp"
#include "cl/izar_envelope.hpp"
#include "cl/node.hpp"
#include <iostream>

using namespace cl;
namespace {
usize negatives(const Spec &s, const BeaconState &state, const Root &root,
                const SignedBeaconBlock &block, const NewPayloadRequest &request,
                const SignedExecutionPayloadEnvelope &observed) {
    usize n = 0;
    auto reject = [&](std::string_view why, auto run) {
        try {
            run();
        } catch (const Invalid &error) {
            if (std::string_view(error.what()).find(why) == std::string_view::npos)
                throw;
            ++n;
            return;
        }
        throw Invalid("accepted mismatched envelope input");
    };
    auto unchecked = s;
    unchecked.checks_signatures = false;
    reject("verified Izar", [&] { assemble_izar_envelope(unchecked, state, root, block, request); });
    reject("trusted parent", [&] { assemble_izar_envelope(s, state, Root{}, block, request); });
    auto bad_block = [&](auto change, auto reason) {
        auto bad = block;
        change(bad);
        reject(reason, [&] { assemble_izar_envelope(s, state, root, bad, request); });
    };
    bad_block([](auto &v) { v.signature[0] ^= 1; }, "noncanonical Izar signed block");
    bad_block([](auto &v) { v.pq_signature[0] ^= 1; }, "invalid XMSS signature");
    bad_block([](auto &v) { v.message.parent_root[0] ^= 1; }, "wrong envelope slot or parent");
    bad_block([](auto &v) { v.message.body.vrf_reveal.edit(0)[0] ^= 1; }, "invalid RANDAO proof");
    bad_block([](auto &v) { v.message.body.signed_execution_payload_bid.message.builder_index = 0; },
              "expected an Izar self-build");
    auto bad_payload = [&](auto change, auto reason, bool rehash = false) {
        auto bad = request;
        change(bad);
        if (rehash)
            bad.execution_payload.block_hash = execution_hash(s, bad);
        reject(reason, [&] { assemble_izar_envelope(s, state, root, block, bad); });
    };
    bad_payload([](auto &v) { ++v.execution_payload.slot_number; }, "wrong envelope slot or parent");
    bad_payload([](auto &v) { v.parent_beacon_block_root[0] ^= 1; }, "wrong envelope slot or parent");
    bad_payload([](auto &v) { ++v.execution_payload.timestamp; }, "execution fields", true);
    bad_payload([](auto &v) { v.execution_payload.transactions.push_back({}); }, "execution fields");
    bad_payload([](auto &v) { v.execution_payload.parent_hash[0] ^= 1; },
                block.message.body.parent_execution_requests == ExecutionRequests{} ? "another payload"
                                                                                    : "missing payload",
                true);
    bad_payload([](auto &v) { v.execution_payload.prev_randao[0] ^= 1; }, "wrong randomness", true);
    bad_payload(
        [](auto &v) {
            auto &withdrawals = v.execution_payload.withdrawals;
            if (withdrawals.empty())
                withdrawals.push_back({});
            else
                withdrawals.edit(0).amount++;
        },
        "withdrawals", true);
    bad_payload([](auto &v) { v.execution_payload.block_hash[0] ^= 1; }, "execution hash");
    bad_payload([](auto &v) { v.execution_payload.gas_limit++; }, "differs from signed", true);
    bad_payload([](auto &v) { v.execution_payload.state_root[0] ^= 1; }, "differs from signed", true);
    bad_payload([](auto &v) { v.execution_requests.withdrawals.push_back({}); }, "differs from signed",
                true);
    bad_payload([](auto &v) { v.versioned_hashes.push_back({}); }, "blob count");
    auto mismatch = [&](auto change, auto reason) {
        auto bad = observed;
        change(bad);
        reject(reason, [&] { assemble_izar_envelope(s, state, root, block, request, &bad); });
    };
    mismatch([](auto &v) { v.pq_signature[0] ^= 1; }, "invalid XMSS signature");
    mismatch([](auto &v) { v.signature[0] ^= 1; }, "captured envelope differs");
    mismatch([](auto &v) { v.message.beacon_block_root[0] ^= 1; }, "captured envelope differs");
    mismatch([](auto &v) { v.message.parent_beacon_block_root[0] ^= 1; }, "captured envelope differs");
    mismatch([](auto &v) { v.message.builder_index = 0; }, "captured envelope differs");
    mismatch([](auto &v) { v.message.execution_requests.deposits.push_back({}); },
             "captured envelope differs");
    return n;
}

void run(int argc, char **argv) {
    ensure(argc >= 6, "izar-envelope-test CONFIG STATE STATE_ROOT ENVELOPE_DIR SIGNED_BLOCK ...");
    auto s = read_network(text(argv[1]));
    auto state = load_state(s, read_file(argv[2]));
    ensure(s.fork == Fork::Izar, "expected Izar state");
    Options options;
    options.quiet = true;
    options.envelopes = argv[4];
    Chain chain(s, state, options);
    ensure(hex(chain.root) == argv[3], "wrong trusted root");
    usize count = 0, skipped = 0, requests = 0, parent_requests = 0, blobs = 0, rejected = 0;
    auto raw = read_file(argv[5]);
    auto block = decode<SignedBeaconBlock>(s, raw);
    for (int i = 5; i < argc; ++i) {
        auto slot = block.message.slot;
        const auto &bid = block.message.body.signed_execution_payload_bid.message;
        Buffer next_bytes;
        SignedBeaconBlock next;
        if (i + 1 < argc) {
            next_bytes = read_file(argv[i + 1]);
            next = decode<SignedBeaconBlock>(s, next_bytes);
        }
        if (i + 1 < argc &&
            next.message.body.signed_execution_payload_bid.message.parent_block_hash != bid.block_hash) {
            ++skipped;
        } else {
            auto source = read_file(options.envelopes / (std::to_string(slot) + ".ssz"));
            auto captured = decode<SignedExecutionPayloadEnvelope>(s, source);
            // A cached payload substitutes for an EL build. Derive both
            // commitments and the parent independently of the envelope.
            NewPayloadRequest input;
            input.execution_payload = captured.message.payload;
            input.execution_requests = captured.message.execution_requests;
            input.parent_beacon_block_root = chain.head;
            for (const auto &commitment : bid.blob_kzg_commitments)
                input.versioned_hashes.push_back(versioned_hash(commitment));
            auto result = assemble_izar_envelope(s, state, chain.root, block, input, &captured);
            ensure(PqCheck{result.proposer_key, result.signing_root, captured.pq_signature}.valid(),
                   "archived signature failed against builder signing root");
            SignedExecutionPayloadEnvelope rebuilt{.message = result.message,
                                                   .pq_signature = captured.pq_signature};
            ensure(encode(s, rebuilt) == source, "signed envelope SSZ mismatch");
            if (!count) {
                rejected = negatives(s, state, chain.root, block, input, captured);
                auto local = assemble_izar_envelope(s, state, chain.root, block, input);
                ensure(local.message == result.message && local.signing_root == result.signing_root &&
                           local.proposer_key == result.proposer_key &&
                           chain.step.state_root() == chain.root,
                       "envelope depended on capture or changed the parent");
            }
            if (!blobs && !input.versioned_hashes.empty()) {
                auto wrong = input;
                wrong.versioned_hashes.edit(0)[0] ^= 1;
                try {
                    assemble_izar_envelope(s, state, chain.root, block, wrong);
                    throw Invalid("accepted wrong versioned hash");
                } catch (const Invalid &e) {
                    if (std::string_view(e.what()) != "wrong self-build commitment")
                        throw;
                    ++rejected;
                }
            }
            blobs += input.versioned_hashes.size();
            parent_requests += block.message.body.parent_execution_requests != ExecutionRequests{};
            requests += input.execution_requests != ExecutionRequests{};
            ++count;
        }
        chain.apply(raw, slot);
        raw = std::move(next_bytes);
        block = std::move(next);
    }
    chain.finish();
    ensure(count && chain.verified_envelopes == count, "missing verified envelope");
    std::cout << "blocks " << chain.blocks << " envelopes " << count << " skipped " << skipped
              << " requests " << requests << " parent_requests " << parent_requests << " blobs " << blobs
              << " rejected " << rejected << " block_root " << hex(chain.head) << " state_root "
              << hex(chain.root) << "\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "izar-envelope-test: " << e.what() << "\n";
        return 1;
    }
}
