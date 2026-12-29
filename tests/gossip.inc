// SPDX-License-Identifier: GPL-3.0-only
// Consensus-specs networking/gossip_* timelines. Only the fixture builder
// can load a history with an artificial clock or finality checkpoint.
} // namespace
namespace cl {
struct FixtureStore {
    static void clock(ForkChoice &fc, u64 ms) {
        fc.tick(ms);
        fc.now = ms;
    }
    static void restore(ForkChoice &fc, const Spec &s) { fc.spec.epochs = s.epochs; }
    static void finalized(ForkChoice &fc, const Checkpoint &cp) {
        fc.finalized_ = cp;
        for (auto &e : fc.entries)
            e.state.finalized_checkpoint = cp;
        fc.dirty = true;
    }
};
} // namespace cl
namespace {
// The networking generator's helpers/gossip.py::get_filename commits to
// the entire SSZ object. In particular, its block roots include the outer
// signature, unlike the block identifiers in the fork-choice fixtures.
void check_gossip_root(const Spec &s, const string &name, const string &kind, const auto &object) {
    if (name != kind + "_" + hex(hash_tree_root(s, object)))
        throw std::runtime_error("gossip fixture root mismatch: " + name);
}

template <class T>
T gossip_fixture(const Spec &s, const fs::path &dir, const J &file, const string &kind) {
    const auto &name = file.get_ref<const string &>();
    auto object = load<T>(s, dir, name);
    check_gossip_root(s, name, kind, object);
    return object;
}

void gossip_case(const Spec &planned, const fs::path &dir, const J &meta) {
    auto s = planned;
    for (auto f : FORKS)
        if (s.has(f))
            s.epochs[usize(f)] = 0;
    auto &blocks = meta.at("blocks");
    auto block = [&](const J &item) {
        return gossip_fixture<SignedBeaconBlock>(s, dir, item.at("block"), "block");
    };
    auto anchor = block(blocks.at(0));
    ForkChoice fc(s, load<BeaconState>(s, dir, "state"), anchor.message);
    Gossip gate(fc);
    auto syncing = [](const Spec &, const NewPayloadRequest &) { return Verdict{Verdict::Syncing}; };
    for (usize j = 0; j < blocks.size(); ++j) {
        const auto &item = blocks.at(j);
        auto b = j ? block(item) : std::move(anchor);
        auto root = hash_tree_root(s, b.message);
        auto status = item.value("payload_status", string{});
        if (item.value("pending", "") == "true")
            continue;
        if (item.value("failed", "") == "true") {
            gate.failed_block(root, status == "VALID" || status == "INVALIDATED");
            continue;
        }
        if (!fc.contains(root)) {
            u64 start = add(fc.genesis_ms(), multiply(b.message.slot, s.slot_duration_ms));
            FixtureStore::clock(fc,
                                start + (item.value("late", "") == "true" ? s.slot_duration_ms - 1 : 0));
            fc.block(b, true, syncing);
        }
        if (item.contains("payload")) {
            auto payload = gossip_fixture<SignedExecutionPayloadEnvelope>(s, dir, item.at("payload"),
                                                                          "execution_payload_envelope");
            fc.envelope(payload, true, syncing);
        }
        if (status == "VALID")
            fc.verdict(root, {Verdict::Valid});
        if (status == "INVALIDATED")
            fc.verdict(root, {Verdict::Rejected});
    }
    if (meta.contains("finalized_checkpoint")) {
        auto &cp = meta.at("finalized_checkpoint");
        auto root = cp.contains("root") ? fixed(cp.at("root")) : hash_tree_root(s, block(cp).message);
        FixtureStore::finalized(fc, {num(cp.at("epoch")), root});
    }
    if (meta.contains("seen_partial_data_column_headers"))
        for (auto &h : meta.at("seen_partial_data_column_headers"))
            gate.partial_header(fixed(h.at("block_root")),
                                gossip_fixture<PartialDataColumnHeader>(s, dir, h.at("header"),
                                                                        "partial_data_column_header"));
    FixtureStore::restore(fc, planned);
    auto &messages = meta.at("messages");
    ensure(messages.is_array() && !messages.empty(), "missing gossip messages");
    usize i = 0;
    for (auto &item : messages) {
        auto name = item.at("message").get<string>();
        auto kind = name.substr(0, name.find("_0x"));
        auto subnet = item.contains("subnet_id") ? num(item.at("subnet_id")) : 0;
        gate.time_ms(item.contains("current_time_ms") ? num(item.at("current_time_ms")) : fc.time_ms());
        string outcome = "valid", why;
        // Bad inputs to this adapter (including SSZ decoding failures) must
        // never count as an expected rejection by the gossip validator.
        auto apply = [&](const auto &value, const auto &...args) {
            try {
                gate.check(value, args...);
            } catch (const Ignore &e) {
                outcome = "ignore";
                why = e.what();
            } catch (const Invalid &e) {
                outcome = "reject";
                why = e.what();
            }
        };
        if (kind == "partial_data_column_sidecar") {
            // Partial reconstruction has a separate group ID supplied by the peer.
            apply(gossip_fixture<PartialDataColumnSidecar>(s, dir, item.at("message"), kind),
                  gossip_fixture<PartialDataColumnGroupId>(s, dir, item.at("group_id"),
                                                           "partial_data_column_group_id"),
                  num(item.at("column_index")), kzg());
        } else {
            using K = wire::Kind;
            static const std::map<string, K> types{{"block", K::Block},
                                                   {"attestation", K::Vote},
                                                   {"single_attestation", K::Vote},
                                                   {"aggregate", K::Aggregate},
                                                   {"voluntary_exit", K::Exit},
                                                   {"proposer_slashing", K::ProposerSlashing},
                                                   {"attester_slashing", K::AttesterSlashing},
                                                   {"bls_to_execution_change", K::Change},
                                                   {"sync_committee_message", K::SyncMessage},
                                                   {"contribution", K::Contribution},
                                                   {"blob_sidecar", K::Blob},
                                                   {"data_column_sidecar", K::Column},
                                                   {"execution_payload_envelope", K::Payload},
                                                   {"execution_payload_bid", K::Bid},
                                                   {"proposer_preferences", K::Preferences},
                                                   {"payload_attestation_message", K::PayloadVote}};
            auto type = types.at(kind);
            ensure(fs::path(name).filename() == name, "invalid message filename");
            auto obj = wire::decode_gossip(s, type, read_file(dir / (name + ".ssz_snappy")));
            if (type == K::Vote)
                ensure(std::holds_alternative<SingleAttestation>(obj) == (kind == "single_attestation"),
                       "wrong vote schema");
            // Even a deliberately invalid signature must match the published
            // SSZ root. Keep this assertion outside apply's verdict handlers.
            std::visit([&](const auto &x) { check_gossip_root(s, name, kind, x); }, obj);
            apply(obj, subnet, (type == K::Blob || type == K::Column) ? &kzg() : nullptr);
        }
        if (outcome != item.at("expected").get<string>())
            throw std::runtime_error("message " + std::to_string(i) + " got " + outcome + " (" + why +
                                     "), expected " + item.at("expected").get<string>() + " " +
                                     item.value("reason", ""));
        ++i;
    }
}
