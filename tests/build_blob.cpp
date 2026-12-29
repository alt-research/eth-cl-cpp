// SPDX-License-Identifier: GPL-3.0-only
// Unsigned test-only build against the disposable chain in build_blob.py.
#include "cl/build_payload.hpp"
#include <iostream>

using namespace cl;
int main(int argc, char **argv) {
    try {
        ensure(argc >= 5, "build-blob-test PORT JWT SETUP HEAD [EXPECTED_ERROR ...]");
        std::string port = argv[1];
        ensure(!port.empty() && port.size() <= 5 && port.find_first_not_of("0123456789") == port.npos,
               "invalid loopback port");
        Options opts;
        opts.engine = "http://127.0.0.1:" + port;
        opts.secret = argv[2];
        opts.bogota_time = 0;
        Kzg kzg(argv[3]);
        Spec s;
        s.epochs.fill(0);
        s.fork = Fork::Izar;
        s.deposit_chain_id = 31337;
        PayloadBuild attrs{};
        auto head = unhex(argv[4]);
        ensure(head.size() == 32, "expected execution parent");
        attrs.head = chunk(head);
        attrs.slot = 2;
        attrs.timestamp = 24;
        attrs.parent_number = 1;
        attrs.target_gas_limit = attrs.parent_gas_limit = 30000000;
        attrs.parent_beacon_root = Root{0x11};
        attrs.prev_randao = Root{0x22};
        attrs.fee_recipient = Address{0x33};
        auto built = build_payload(opts, s, attrs, &kzg);
        auto &p = built.request.execution_payload;
        ensure(p.transactions.size() == 1 && p.blob_gas_used == 131072 &&
                   built.request.versioned_hashes.size() == 1 && built.commitments.size() == 1 &&
                   built.blobs.size() == 1 && built.cell_proofs.size() == 128,
               "expected a one-blob candidate");
        auto bytes = built.blobs.front();
        append(bytes, built.commitments.front());
        for (auto &proof : built.cell_proofs)
            append(bytes, proof);
        append(bytes, built.request.versioned_hashes[0]);
        std::cout << "bundle_digest " << hex(sha256(bytes)) << "\nblock_hash " << hex(p.block_hash)
                  << "\n";
        // Reuse the same validated setup for the recorded negative cases.
        for (int i = 5; i < argc; ++i) {
            try {
                build_payload(opts, s, attrs, &kzg);
            } catch (const Invalid &e) {
                if (std::string_view(e.what()).find(argv[i]) == std::string_view::npos)
                    throw;
                continue;
            }
            throw Invalid("accepted a corrupted blob bundle");
        }
    } catch (const std::exception &e) {
        std::cerr << "build-blob-test " << e.what() << "\n";
        return 1;
    }
}
