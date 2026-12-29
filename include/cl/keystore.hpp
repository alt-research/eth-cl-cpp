// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "io.hpp"
#include "types.hpp"

namespace cl {
struct ValidatorKey {
    Root key_seed{}, vrf_seed{};
    PqPubkey public_key{}, vrf_root{};

    ValidatorKey() = default;
    ValidatorKey(const ValidatorKey &) = delete;
    ValidatorKey &operator=(const ValidatorKey &) = delete;
    ValidatorKey(ValidatorKey &&) noexcept;
    ValidatorKey &operator=(ValidatorKey &&) noexcept;
    ~ValidatorKey();

  private:
    void clear() noexcept;
};

// Rattle Izar devnet files with ASCII passwords, scrypt and AES-128-CTR.
// Callers still have to check the public key and VRF root against the state.
ValidatorKey load_validator_key(const fs::path &keystore, const fs::path &password);
} // namespace cl
