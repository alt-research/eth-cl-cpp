// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"

namespace cl {
// Stateless Izar signing primitive for devnet interoperability. The caller
// must authenticate the public key and durably reserve this one-time leaf
// for this signing root before calling, including across processes and restarts.
// This function has no slashing database or leaf allocator. Never sign two
// different messages at the same leaf. Expects the level-10 Rattle cache.
PqSignature sign_xmss(const Root &key_seed, const PqPubkey &public_key, View cache, u32 leaf,
                      const Root &signing_root);
} // namespace cl
