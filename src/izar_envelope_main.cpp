// SPDX-License-Identifier: GPL-3.0-only
#include "cl/izar_envelope.hpp"
#include "cl/node.hpp"
#include "cl/publish.hpp"
#include <iostream>

using namespace cl;
namespace {
constexpr auto usage = R"(izar-envelope CONFIG STATE STATE_ROOT SIGNED_BLOCK REQUEST
              [--out FILE] [--check SIGNED_ENVELOPE]

Verify an Izar self-build against an anchored signed block. REQUEST is the
local NewPayloadRequest SSZ. --out writes a new unsigned ExecutionPayloadEnvelope
SSZ file. --check also compares and verifies an existing signed envelope.
This offline command never signs, submits or runs the execution payload.
)";

void run(int argc, char **argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return;
    }
    ensure(argc == 6 || argc == 8 || argc == 10, usage);
    fs::path output, check;
    for (int i = 6; i < argc; i += 2) {
        std::string_view flag(argv[i]), path(argv[i + 1]);
        ensure(!path.empty() && !path.starts_with("--"), "missing path");
        if (flag == "--out" && output.empty())
            output = path;
        else if (flag == "--check" && check.empty())
            check = path;
        else
            throw Invalid("unknown or duplicate option");
    }
    std::string_view raw(argv[3]);
    ensure(raw.size() == 66 && raw.starts_with("0x"), "expected a 32-byte 0x root");
    auto anchor = chunk(unhex(raw));
    auto s = read_network(text(argv[1]));
    auto state = load_state(s, read_file(argv[2]));
    ensure(s.fork == Fork::Izar, "expected Izar checkpoint");
    auto block = decode<SignedBeaconBlock>(s, read_file(argv[4]));
    auto request = decode<NewPayloadRequest>(s, read_file(argv[5]));
    std::optional<SignedExecutionPayloadEnvelope> observed;
    if (!check.empty())
        observed = decode<SignedExecutionPayloadEnvelope>(s, read_file(check));
    auto result = assemble_izar_envelope(s, std::move(state), anchor, block, request,
                                         observed ? &*observed : nullptr);
    if (!output.empty())
        publish(output, encode(s, result.message));
    std::cout << "slot " << block.message.slot << " proposer " << block.message.proposer_index
              << " block_root " << hex(result.message.beacon_block_root) << " payload_hash "
              << hex(result.message.payload.block_hash) << " signing_root " << hex(result.signing_root)
              << " checked_signature " << bool(observed) << "\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "izar-envelope: " << e.what() << "\n";
        return 1;
    }
}
