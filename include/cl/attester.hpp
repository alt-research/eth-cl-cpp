// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "journal.hpp"
#include "keystore.hpp"
#include "transition.hpp"
#include "xmss_sign.hpp"
#include <optional>

namespace cl {
// The caller must verify the older head and its payload before supplying this context.
struct FullAttestationHead {
    u64 slot;
    Root root;
};

// Call only after checking the validator, duty, head and checkpoint roots.
// Never reuse a reservation, even when the network rejects the submission.
inline SingleAttestation
sign_izar_attestation(const Spec &s, const Root &genesis, const SingleAttestation &unsigned_vote,
                      const ValidatorKey &key, LeafJournal &journal, View cache,
                      std::optional<FullAttestationHead> full_head = {}) {
    ensure(journal.matches(genesis, key.public_key), "wrong validator journal identity");
    const auto &data = unsigned_vote.data;
    ensure(s.fork == Fork::Izar && s.slots_per_epoch &&
               data.slot / s.slots_per_epoch == data.target.epoch &&
               data.source.epoch < data.target.epoch && unsigned_vote.pq_signature == PqSignature{},
           "invalid Izar vote");
    if (full_head)
        ensure(data.index == 1 && full_head->root != Root{} &&
                   full_head->root == data.beacon_block_root && full_head->slot < data.slot &&
                   data.slot - full_head->slot <= 2,
               "invalid full-head vote");
    else
        ensure(data.index == 0, "invalid same-slot vote");
    const auto domain = compute_domain(s, DOMAIN_BEACON_ATTESTER, s.version(s.fork), genesis);
    const auto signing = signing_root(s, data, domain);
    auto result = unsigned_vote;
    const auto leaf = journal.reserve(data.source.epoch, data.target.epoch);
    result.pq_signature = sign_xmss(key.key_seed, key.public_key, cache, u32(leaf), signing);
    return result;
}
} // namespace cl
