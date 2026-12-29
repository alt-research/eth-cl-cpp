// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"

namespace cl {
// Orbit devnet only. Verify the 32 ETH, zero sweep threshold profile of
// Rattle's Izar make-deposit. Destination, chain ID and transferred value
// belong to the enclosing transaction and must be checked by the caller.
inline void check_orb_deposit(View calldata, const PqPubkey &pubkey, const PqPubkey &vrf_root,
                              const Address &withdrawal) {
    ensure(calldata.size() == 420, "wrong Orbit deposit calldata length");
    DepositData data{};
    data.amount = 32'000'000'000ULL; // Gwei
    std::copy(pubkey.begin(), pubkey.end(), data.pubkey.begin() + 8);
    data.withdrawal_credentials[0] = 2;
    std::copy(withdrawal.begin(), withdrawal.end(), data.withdrawal_credentials.begin() + 12);
    std::copy(vrf_root.begin(), vrf_root.end(), data.signature.begin());
    const auto root = hash_tree_root(Spec(false, Fork::Izar), data);

    // Reconstruct the canonical ABI. Offsets start after the four-byte selector.
    // Requiring byte equality checks all high words, padding and field lengths.
    Bytes<420> expected{0x22, 0x89, 0x51, 0x18}; // deposit(bytes,bytes,bytes,bytes32)
    auto word = [&](usize offset, u16 n) {
        expected[4 + offset + 30] = u8(n >> 8);
        expected[4 + offset + 31] = u8(n);
    };
    auto field = [&](usize index, u16 offset, View bytes) {
        word(index * 32, offset);
        word(offset, u16(bytes.size()));
        std::copy(bytes.begin(), bytes.end(), expected.begin() + 4 + offset + 32);
    };
    field(0, 0x80, data.pubkey);
    field(1, 0xe0, data.withdrawal_credentials);
    field(2, 0x120, data.signature);
    std::copy(root.begin(), root.end(), expected.begin() + 4 + 3 * 32);
    ensure(std::ranges::equal(calldata, expected), "Orbit deposit fields or SSZ root mismatch");
}
} // namespace cl
