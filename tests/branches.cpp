// SPDX-License-Identifier: GPL-3.0-only
// Fixture adapters for consensus-specs and Teku's ForkChoiceIntegrationTest.
#include "cl/fork_choice.hpp"
#include "cl/collection.hpp"
#include "cl/gossip.hpp"
#include <yaml.h>
#include <json.hpp>
#include <charconv>
#include <iostream>
#include <memory>
using namespace cl;
namespace {
using J = nlohmann::json;
using std::string;
J parse(yaml_document_t &doc, yaml_node_t *n, unsigned depth = 0) {
    ensure(n && depth <= 20, "invalid YAML tree");
    if (n->type == YAML_SCALAR_NODE)
        return string(reinterpret_cast<char *>(n->data.scalar.value), n->data.scalar.length);
    if (n->type == YAML_SEQUENCE_NODE) {
        auto result = J::array();
        for (auto it = n->data.sequence.items.start; it != n->data.sequence.items.top; ++it)
            result.push_back(parse(doc, yaml_document_get_node(&doc, *it), depth + 1));
        return result;
    }
    ensure(n->type == YAML_MAPPING_NODE, "unknown YAML node");
    auto result = J::object();
    for (auto it = n->data.mapping.pairs.start; it != n->data.mapping.pairs.top; ++it) {
        auto key = parse(doc, yaml_document_get_node(&doc, it->key), depth + 1).get<string>();
        ensure(!result.contains(key), "duplicate YAML field");
        result[key] = parse(doc, yaml_document_get_node(&doc, it->value), depth + 1);
    }
    return result;
}
J yaml(const fs::path &file) {
    auto raw = read_file(file);
    yaml_parser_t parser;
    ensure(yaml_parser_initialize(&parser), "YAML allocation");
    yaml_parser_set_input_string(&parser, raw.data(), raw.size());
    yaml_document_t doc;
    auto ok = yaml_parser_load(&parser, &doc);
    yaml_parser_delete(&parser);
    ensure(ok, "cannot load YAML");
    try {
        auto out = parse(doc, yaml_document_get_root_node(&doc));
        yaml_document_delete(&doc);
        return out;
    } catch (...) {
        yaml_document_delete(&doc);
        throw;
    }
}
u64 num(const J &value) {
    auto &s = value.get_ref<const string &>();
    u64 x = 0;
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), x);
    ensure(ec == std::errc{} && p == s.data() + s.size(), "invalid fixture number");
    return x;
}
template <usize N = 32> Bytes<N> fixed(const J &value) {
    auto bytes = unhex(value.get<string>());
    ensure(bytes.size() == N, "invalid hex field");
    Bytes<N> result;
    std::copy_n(bytes.begin(), N, result.begin());
    return result;
}
Checkpoint point(const J &v) {
    return {num(v.at("epoch")), fixed(v.at("root"))};
}
void check(ForkChoice &store, const J &checks) {
    const Confirmation *c = checks.contains("confirmed_root") ? &store.confirm_slot() : nullptr;
    for (auto &[name, v] : checks.items()) {
        bool ok = false;
        if (c && name == "previous_epoch_observed_justified_checkpoint")
            ok = c->previous == point(v);
        else if (c && name == "current_epoch_observed_justified_checkpoint")
            ok = c->current == point(v);
        else if (c && name == "previous_epoch_greatest_unrealized_checkpoint")
            ok = c->greatest == point(v);
        else if (c && name == "previous_slot_head")
            ok = c->previous_head == fixed(v);
        else if (c && name == "current_slot_head")
            ok = c->current_head == fixed(v);
        else if (c && name == "confirmed_root")
            ok = c->confirmed == fixed(v);
        else if (c && name == "safe_execution_block_hash")
            ok = c->safe == fixed(v);
        else if (name == "head") {
            auto tip = store.head();
            if (v.is_string())
                ok = tip.root == fixed(v);
            else {
                ok = tip.root == fixed(v.at("root")) &&
                     store.state(tip.root).latest_block_header.slot == num(v.at("slot"));
                if (v.contains("payload_status"))
                    ok &= usize(tip.status) == num(v.at("payload_status"));
            }
        } else if (name == "time")
            ok = store.time_ms() / 1000 == num(v);
        else if (name == "genesis_time")
            ok = store.genesis_ms() / 1000 == num(v);
        else if (name == "justified_checkpoint")
            ok = store.justified() == point(v);
        else if (name == "finalized_checkpoint")
            ok = store.finalized() == point(v);
        else if (name == "proposer_boost_root")
            ok = store.boost_root() == fixed(v);
        else if (name == "block_in_store")
            ok = store.contains(fixed(v));
        else if (name == "block_not_in_store")
            ok = !store.contains(fixed(v));
        else if (name == "justified_checkpoint_epoch")
            ok = store.justified().epoch == num(v);
        else if (name == "get_proposer_head")
            ok = store.proposer_head() == fixed(v);
        else if (name == "viable_for_head_roots_and_weights") {
            auto actual = store.leaves();
            std::vector<Tip> wanted;
            for (auto &leaf : v)
                wanted.push_back({fixed(leaf.at("root")),
                                  leaf.contains("payload_status")
                                      ? Branch(num(leaf.at("payload_status")))
                                      : Branch::Pending,
                                  num(leaf.at("weight"))});
            std::sort(actual.begin(), actual.end());
            std::sort(wanted.begin(), wanted.end());
            ok = actual == wanted;
            if (!ok) {
                for (auto &tip : actual)
                    std::cerr << "have " << hex(tip.root).substr(0, 12) << " " << usize(tip.status)
                              << " " << tip.weight << "\n";
                for (auto &tip : wanted)
                    std::cerr << "want " << hex(tip.root).substr(0, 12) << " " << usize(tip.status)
                              << " " << tip.weight << "\n";
            }
        } else if (name == "payload_timeliness_vote" || name == "payload_data_availability_vote") {
            auto &actual = store.votes(fixed(v.at("block_root")));
            const auto &votes = v.at("votes");
            ok = actual.size() == votes.size();
            for (usize i = 0; ok && i < actual.size(); ++i) {
                auto expected = votes[i].get<string>();
                if (!actual[i])
                    ok = expected == "null" || expected.empty();
                else
                    ok = (name == "payload_timeliness_vote" ? actual[i]->first : actual[i]->second)
                             ? expected == "true"
                             : expected == "false";
            }
        } else
            throw std::runtime_error("unsupported check " + name);
        if (!ok)
            throw std::runtime_error(name + " mismatch at slot " + std::to_string(store.slot()));
    }
}
template <class T> T load(const Spec &s, const fs::path &dir, const string &name) {
    ensure(!name.empty() && fs::path(name).filename() == name, "invalid case filename");
    return decode<T>(s, read_file(dir / (name + ".ssz_snappy")));
}
const Kzg &kzg() {
    static const Kzg setup(".deps/c-kzg/src/trusted_setup.txt");
    return setup;
}
bool available(const Spec &s, const J &row, const fs::path &dir, const Root &root,
               const Seq<Pubkey, Shape::BlobCommitments> &keys) {
    if (row.contains("columns")) {
        auto &columns = row.at("columns");
        if (columns.empty())
            return false;
        std::set<u64> seen;
        for (auto &name : columns) {
            auto column = load<DataColumnSidecar>(s, dir, name);
            if (!s.has(Fork::Gloas) && (!column_included(s, column) ||
                                        hash_tree_root(s, column.signed_block_header.message) != root))
                return false;
            if (!kzg().column(s, column, keys.items()))
                return false;
            seen.insert(column.index);
        }
        return s.has(Fork::Gloas) || seen.size() == s.number_of_columns;
    }
    if (row.contains("blobs")) {
        auto blobs = load<Seq<Seq<u8, Shape::Blob>, Shape::BlobCommitments>>(s, dir, row.at("blobs"));
        const auto &proofs = row.at("proofs");
        if (blobs.size() != keys.size() || proofs.size() != keys.size())
            return false;
        for (usize i = 0; i < keys.size(); ++i) {
            BlobSidecar sidecar;
            sidecar.blob = blobs[i];
            sidecar.kzg_commitment = keys[i];
            sidecar.kzg_proof = fixed<48>(proofs[i]);
            if (!kzg().blob(sidecar))
                return false;
        }
        return true;
    }
    return !s.has(Fork::Deneb) || s.has(Fork::Fulu) || keys.empty();
}
#include "gossip.inc"
#include "collection.inc"
void spec_case(Spec s, const fs::path &dir) {
    if (fs::exists(dir / "config.yaml"))
        configure(s, dir / "config.yaml");
    else
        for (auto f : FORKS)
            if (f <= s.fork)
                s.epochs[usize(f)] = 0;
    if (fs::exists(dir / "meta.yaml")) {
        auto meta = yaml(dir / "meta.yaml");
        if (meta.contains("bls_setting"))
            s.checks_signatures = num(meta.at("bls_setting")) != 2;
        if (meta.contains("messages"))
            return gossip_case(s, dir, meta);
    }
    if (fs::exists(dir / "initial_state.ssz_snappy"))
        return collection_case(s, dir);
    auto state = load<BeaconState>(s, dir, "anchor_state");
    auto anchor = load<BeaconBlock>(s, dir, "anchor_block");
    ForkChoice store(s, std::move(state), anchor);
    auto steps = yaml(dir / "steps.yaml");
    ensure(steps.is_array() && !steps.empty(), "missing test steps");
    std::map<Root, Verdict> responses;
    auto valid = [&](const Spec &, const NewPayloadRequest &r) {
        auto it = responses.find(r.execution_payload.block_hash);
        return it == responses.end() ? Verdict{Verdict::Valid} : it->second;
    };
    usize i = 0;
    for (auto &row : steps) {
        auto apply = [&]() {
            if (row.contains("payload_status")) {
                auto &status = row.at("payload_status");
                auto &name = status.at("status");
                Verdict result{Verdict::Valid};
                if (name == "SYNCING" || name == "ACCEPTED")
                    result.status = Verdict::Syncing;
                else if (name == "INVALID" || name == "INVALID_BLOCK_HASH")
                    result.status = Verdict::Rejected;
                else if (name != "VALID")
                    throw std::runtime_error("unknown Engine status");
                if (status.at("latest_valid_hash") != "null")
                    result.latest_valid = fixed(status.at("latest_valid_hash"));
                responses[fixed(row.at("block_hash"))] = result;
                return;
            }
            if (row.contains("tick"))
                return store.tick(multiply(num(row.at("tick")), 1000));
            if (row.contains("pow_block"))
                return store.pow_block(load<PowBlock>(s, dir, row.at("pow_block")));
            if (row.contains("block")) {
                auto signed_block = load<SignedBeaconBlock>(s, dir, row.at("block"));
                const auto &b = signed_block.message;
                bool ok = available(s, row, dir, hash_tree_root(s, b), b.body.blob_kzg_commitments);
                return store.block(signed_block, ok, valid);
            }
            if (row.contains("attestation"))
                return store.attest(load<Attestation>(s, dir, row.at("attestation")));
            if (row.contains("attester_slashing"))
                return store.slash(load<AttesterSlashing>(s, dir, row.at("attester_slashing")));
            if (row.contains("execution_payload")) {
                auto e = load<SignedExecutionPayloadEnvelope>(s, dir, row.at("execution_payload"));
                auto root = e.message.beacon_block_root;
                auto &bid = store.state(root).latest_execution_payload_bid;
                return store.envelope(e, available(s, row, dir, root, bid.blob_kzg_commitments), valid);
            }
            if (row.contains("payload_attestation_message"))
                return store.payload_vote(
                    load<PayloadAttestationMessage>(s, dir, row.at("payload_attestation_message")));
            throw std::runtime_error("unknown action " + row.begin().key());
        };
        try {
            if (row.contains("checks"))
                check(store, row.at("checks"));
            else {
                const bool expect = !row.contains("valid") || row.at("valid") == "true";
                bool accepted = true;
                try {
                    apply();
                } catch (const Invalid &) {
                    if (expect)
                        throw;
                    accepted = false;
                }
                if (accepted != expect)
                    throw std::runtime_error("accepted invalid operation");
            }
        } catch (const std::exception &e) {
            throw std::runtime_error("step " + std::to_string(i) + " " + e.what());
        }
        ++i;
    }
}
void teku_case(const fs::path &dir, const fs::path &file) {
    Spec s(true);
    auto data = yaml(file);
    auto cache = dir / "cache";
    auto state = decode<BeaconState>(s, read_file(cache / data.at("genesis").get<string>()));
    auto anchor = zero<BeaconBlock>(s);
    anchor.state_root = hash_tree_root(s, state);
    ForkChoice store(s, std::move(state), anchor);
    std::vector<SignedBeaconBlock> blocks;
    std::vector<Attestation> votes;
    auto add = [&](auto &x) {
        try {
            store.block(x, true, {});
            return true;
        } catch (const Invalid &) {
            return false;
        }
    };
    auto attest = [&](auto &x) {
        try {
            store.attest(x);
            return true;
        } catch (const Invalid &) {
            return false;
        }
    };
    for (auto &row : data.at("steps")) {
        std::erase_if(blocks, add);
        std::erase_if(votes, attest);
        if (row.contains("slot"))
            store.tick(store.genesis_ms() + s.slot_duration_ms * num(row.at("slot")));
        else if (row.contains("block")) {
            auto b = decode<SignedBeaconBlock>(s, read_file(cache / row.at("block").get<string>()));
            for (auto &a : b.message.body.attestations.items())
                votes.push_back(a);
            if (!add(b))
                blocks.push_back(std::move(b));
        } else if (row.contains("attestation")) {
            auto a = decode<Attestation>(s, read_file(cache / row.at("attestation").get<string>()));
            if (!attest(a))
                votes.push_back(std::move(a));
        } else
            check(store, row.at("checks"));
    }
}
} // namespace
int main(int argc, char **argv) {
    if (argc < 3) {
        std::cerr << "usage: branches TESTS preset/fork/suite[/handler] | branches --teku RESOURCES\n";
        return 2;
    }
    set_threads(1);
    usize passed = 0, failed = 0;
    auto run = [&](auto path, auto test) {
        try {
            test();
            ++passed;
        } catch (const std::exception &e) {
            ++failed;
            std::cerr << path.string() << " " << e.what() << "\n";
        }
    };
    if (string(argv[1]) == "--teku") {
        fs::path base = argv[2];
        for (auto kind : {"valid_block", "invalid_block", "valid_attestation", "invalid_attestation"})
            for (auto &f : fs::directory_iterator(base / kind))
                if (f.path().extension() == ".yaml")
                    run(f.path(), [&] { teku_case(base, f.path()); });
        if (passed + failed != 32)
            throw std::runtime_error("wrong Teku case count");
    } else
        for (int arg = 2; arg < argc; ++arg) {
            fs::path which = argv[arg];
            auto it = which.begin();
            bool minimal = *it == "minimal";
            Spec spec(minimal, parse_fork((++it)->string()));
            for (auto &f : fs::recursive_directory_iterator(fs::path(argv[1]) / which))
                if (f.path().filename() == "steps.yaml" ||
                    (f.path().filename() == "meta.yaml" &&
                     f.path().string().find("/networking/gossip_") != string::npos)) {
                    auto dir = f.path().parent_path();
                    run(dir, [&] { spec_case(spec, dir); });
                }
        }
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed || !passed;
}
