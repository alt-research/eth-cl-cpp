// SPDX-License-Identifier: GPL-3.0-only
// Included by rest_main.cpp. Decode one signed pair at the checkpoint fork.
AttesterSlashing parse_attester_slashing(const Spec &spec, const string &body) {
    ensure(body.find('\0') == body.npos, "invalid attester slashing body");
    using Event = Json::parse_event_t;
    std::array<std::set<string>, 4> keys;
    auto guard = [&](int depth, Event event, Json &value) {
        if (event == Event::object_start) {
            ensure(depth >= 0 && depth < 4, "nested attester slashing field");
            keys[depth].clear();
        } else if (event == Event::key)
            ensure(keys.at(depth - 1).insert(value.get_ref<const string &>()).second,
                   "duplicate attester slashing field");
        else if (event == Event::array_start)
            ensure(depth == 2, "nested attester slashing array");
        else if (event == Event::value)
            ensure(value.is_string(), "invalid attester slashing value");
        return true;
    };
    auto checkpoint = [](const Json &row) {
        ensure(row.is_object() && row.size() == 2, "invalid attestation checkpoint");
        return Checkpoint{pool_number(row.at("epoch")), parse_root(row.at("root").get_ref<const string &>())};
    };
    auto indexed = [&](const Json &row) {
        ensure(row.is_object() && row.size() == 3, "invalid indexed attestation");
        const auto &ids = row.at("attesting_indices");
        ensure(ids.is_array() && !ids.empty(), "missing attesting indices");
        bounds(Shape::AttestingIndices, spec).check(ids.size());
        IndexedAttestation vote;
        for (const auto &id : ids)
            vote.attesting_indices.push_back(pool_number(id));
        const auto &data = row.at("data");
        ensure(data.is_object() && data.size() == 5, "invalid attestation data");
        vote.data = {pool_number(data.at("slot")), pool_number(data.at("index")),
                     parse_root(data.at("beacon_block_root").get_ref<const string &>()),
                     checkpoint(data.at("source")), checkpoint(data.at("target"))};
        if (spec.has(Fork::Izar)) {
            const auto &sigs = row.at("pq_signatures");
            ensure(sigs.is_array() && sigs.size() == ids.size(), "wrong attester signature count");
            for (const auto &sig : sigs) {
                PqSignature bytes;
                pool_hex(sig, bytes);
                vote.pq_signatures.push_back(bytes);
            }
        } else
            pool_hex(row.at("signature"), vote.signature);
        return vote;
    };
    try {
        const auto row = Json::parse(body, guard, false);
        ensure(row.is_object() && row.size() == 2, "expected one attester slashing");
        return {indexed(row.at("attestation_1")), indexed(row.at("attestation_2"))};
    } catch (const Json::exception &) {
        throw Invalid("invalid attester slashing JSON");
    }
}

Response submit_attester_slashing(const Snapshot &snap, const Request &req, const string &body, u16 port,
                                  string_view version) {
    const auto &spec = snap.spec;
    ensure(req.query.empty(), "unexpected attester slashing query");
    ensure(version == names[usize(spec.fork)], "expected checkpoint Eth-Consensus-Version");
    if (!current_checkpoint(snap) || !spec.permits_attester_slashings(snap.slot))
        return Response::error(503, "Current checkpoint with attester slashings enabled required");
    std::unique_lock writer(snap.evidence_writer, std::try_to_lock);
    if (!writer)
        return Response::error(503, "Attester slashing publisher busy");
    const auto proof = parse_attester_slashing(spec, body);
    if (spec.has(Fork::Izar) && !spec.orb_devnet_2)
        ensure(proof.attestation_1.attesting_indices.size() + proof.attestation_2.attesting_indices.size() <=
                   spec.max_attester_slashing_signatures_per_block,
               "too many attester slashing signatures");

    BeaconState basis;
    basis.slot = snap.slot;
    basis.fork = snap.signing_fork;
    basis.genesis_validators_root = snap.genesis_validators_root;
    basis.validators = snap.validators;
    Shared cache;
    Step step(spec, basis, cache);
    const auto slashable = step.check_attester_slashing(proof);
    step.settle();
    // A different proof may add new validators to an existing intersection.
    // Prepare all allocations before publication. Only writers touch the set.
    std::set<usize> fresh;
    for (auto index : slashable)
        if (!snap.reported_attesters.contains(index))
            fresh.insert(index);
    if (fresh.empty())
        return {};
    std::map<u64, string> pending;
    pending.emplace(*fresh.begin(), BlockJson(spec).field(proof).dump());
    const auto &payload = pending.begin()->second;
    const auto bytes = snap.evidence_bytes + payload.size();
    if (snap.published_evidence.size() >= 1024 || bytes > 8u << 20)
        return Response::error(503, "Attester slashing pool full");
    if (!current_checkpoint(snap))
        return Response::error(503, "Attester slashing epoch expired");
    if (local_post(port, evidence_route, payload, nullptr, names[usize(spec.fork)]) != 200)
        return Response::error(500, "Publisher did not acknowledge the attester slashing");
    snap.reported_attesters.merge(fresh);
    snap.evidence_bytes = bytes;
    std::lock_guard lock(snap.evidence_reader);
    snap.published_evidence.merge(pending);
    return {};
}
