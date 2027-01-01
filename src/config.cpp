// SPDX-License-Identifier: GPL-3.0-only
// Network and preset configuration, following eth-cl-rattle crates/config.
#include "cl/config.hpp"
#include <yaml.h>
#include <charconv>
#include <cctype>
#include <map>
#include <set>
namespace cl {
namespace {
using std::string;
struct Document {
    yaml_document_t doc{};
    Document(const Document &) = delete;
    explicit Document(std::string_view text) {
        yaml_parser_t p;
        ensure(yaml_parser_initialize(&p), "cannot initialize YAML parser");
        yaml_parser_set_input_string(&p, reinterpret_cast<const u8 *>(text.data()), text.size());
        bool ok = yaml_parser_load(&p, &doc);
        bool single = false;
        yaml_document_t extra{};
        if (ok && yaml_parser_load(&p, &extra)) {
            single = !yaml_document_get_root_node(&extra);
            yaml_document_delete(&extra);
        }
        yaml_parser_delete(&p);
        if (ok && !single)
            yaml_document_delete(&doc);
        ensure(ok && single, "expected one YAML config document");
    }
    ~Document() { yaml_document_delete(&doc); }
    static string scalar(yaml_node_t *n) {
        ensure(n && n->type == YAML_SCALAR_NODE, "expected scalar setting");
        return {reinterpret_cast<const char *>(n->data.scalar.value), n->data.scalar.length};
    }
    std::map<string, yaml_node_t *> fields(yaml_node_t *node) {
        ensure(node && node->type == YAML_MAPPING_NODE, "expected config mapping");
        std::map<string, yaml_node_t *> out;
        for (auto *i = node->data.mapping.pairs.start; i != node->data.mapping.pairs.top; ++i) {
            auto key = scalar(yaml_document_get_node(&doc, i->key));
            for (auto &c : key)
                c = char(std::tolower(static_cast<unsigned char>(c)));
            ensure(out.emplace(key, yaml_document_get_node(&doc, i->value)).second, "duplicate setting");
        }
        return out;
    }
};
string digits(yaml_node_t *node) {
    auto value = Document::scalar(node);
    value.erase(std::remove(value.begin(), value.end(), '_'), value.end());
    ensure(!value.empty(), "empty numeric config");
    return value;
}
u64 number(yaml_node_t *node) {
    auto v = digits(node);
    u64 value = 0;
    auto r = std::from_chars(v.data(), v.data() + v.size(), value);
    ensure(r.ec == std::errc{} && r.ptr == v.data() + v.size(), "invalid numeric config");
    return value;
}
template <usize N> Bytes<N> bytes(yaml_node_t *node) {
    auto raw = unhex(Document::scalar(node));
    ensure(raw.size() == N, "wrong fixed-length config field");
    Bytes<N> out;
    std::copy_n(raw.begin(), N, out.begin());
    return out;
}
Root difficulty(yaml_node_t *node) {
    Root result{};
    for (auto c : digits(node)) {
        ensure(c >= '0' && c <= '9', "nondecimal terminal difficulty");
        unsigned carry = c - '0';
        for (auto &b : result) {
            carry += unsigned(b) * 10;
            b = u8(carry);
            carry >>= 8;
        }
        ensure(!carry, "terminal difficulty exceeds 256 bits");
    }
    return result;
}
using Schedule = std::vector<std::pair<u64, u64>>;
Schedule schedule(Document &d, yaml_node_t *node, const char *field) {
    ensure(node->type == YAML_SEQUENCE_NODE, "expected schedule entries");
    Schedule result;
    std::set<u64> seen;
    for (auto *i = node->data.sequence.items.start; i != node->data.sequence.items.top; ++i) {
        auto row = d.fields(yaml_document_get_node(&d.doc, *i));
        ensure(row.contains("epoch") && row.contains(field), "incomplete schedule");
        auto epoch = number(row.at("epoch"));
        ensure(epoch == FAR_FUTURE || seen.insert(epoch).second, "duplicate schedule epoch");
        result.emplace_back(epoch, number(row.at(field)));
    }
    return result;
}
u64 legacy_pause(const Spec &s) {
    auto fork = s.version(Fork::Phase0);
    if (fork == Bytes<4>{} && s.deposit_chain_id == 1)
        return 501248;
    if (fork == Bytes<4>{0x90, 0, 0, 0x69} && s.deposit_chain_id == 11155111)
        return 373880;
    if (fork == Bytes<4>{0x10, 0, 9, 0x10} && s.deposit_chain_id == 560048)
        return 148672;
    return FAR_FUTURE;
}
Spec parse(std::string_view input, const Spec *overlay, NetworkIdentity *identity = nullptr) {
    Document d(input);
    auto config = d.fields(yaml_document_get_root_node(&d.doc));
    ensure(overlay || !config.empty(), "empty network config");
    auto small = overlay && overlay->slots_per_epoch == 8;
    if (config.contains("preset_base")) {
        auto base = Document::scalar(config.at("preset_base"));
        ensure(base == "minimal" || base == "mainnet", "unknown preset");
        ensure(!overlay || small == (base == "minimal"), "preset mismatch");
        small = base == "minimal";
    }
    if (identity) {
        identity->preset_base = small ? "minimal" : "mainnet";
        identity->config_name = {};
        // CONFIG_NAME is a free-form YAML setting, not a consensus field.
        // Export only recognized public names, never an arbitrary local label.
        auto it = config.find("config_name");
        if (it != config.end() && it->second->type == YAML_SCALAR_NODE) {
            const auto name = Document::scalar(it->second);
            for (std::string_view known :
                 {"mainnet", "minimal", "testnet", "sepolia", "hoodi", "holesky", "gnosis", "chiado"})
                if (name == known)
                    identity->config_name = known;
        }
    }
    Spec s = overlay ? *overlay : Spec(small);
    // A full network file is independent of mainnet fork dates. A test
    // fixture, in contrast, changes just the keys of its existing preset.
    if (!overlay) {
        std::fill(s.epochs.begin() + 1, s.epochs.end(), FAR_FUTURE);
        s.blob_schedule.clear();
        s.gas_limit_schedule.clear();
    }
    for (const auto &[key, val] : config) {
        if (key == "blob_schedule")
            s.blob_schedule = schedule(d, val, "max_blobs_per_block");
        else if (key == "gas_limit_schedule")
            s.gas_limit_schedule = schedule(d, val, "gas_limit");
        else if (key == "deposit_contract_address")
            s.deposit_contract_address = bytes<20>(val);
        else if (key == "terminal_block_hash")
            s.terminal_block_hash = bytes<32>(val);
        else if (key == "terminal_total_difficulty")
            s.terminal_total_difficulty = difficulty(val);
        else if (key == "message_domain_valid_snappy")
            s.message_domain_valid_snappy = bytes<4>(val);
        else if (key == "message_domain_invalid_snappy")
            s.message_domain_invalid_snappy = bytes<4>(val);
        else if (key == "seconds_per_slot" && !config.contains("slot_duration_ms")) {
            auto seconds = number(val);
            ensure(seconds <= UINT64_MAX / 1000, "slot duration overflow");
            s.slot_duration_ms = seconds * 1000;
        } else if (key.ends_with("_fork_epoch") || key.ends_with("_fork_version")) {
            auto name = key.substr(0, key.find("_fork_"));
            if (name == "genesis")
                name = "phase0";
            auto it = std::find(names.begin(), names.end(), name);
            if (it == names.end()) {
                if (key.ends_with("_epoch"))
                    s.unsupported_epoch = std::min(s.unsupported_epoch, number(val));
                continue;
            }
            auto i = usize(it - names.begin());
            if (key.ends_with("_version"))
                s.versions[i] = bytes<4>(val);
            else
                s.epochs[i] = number(val);
        } else if (s.set(key, 0))
            s.set(key, number(val));
    }
    if (!overlay) {
        // Orbit measurements v1.7.5 shares the execution chain ID with
        // devnet 1. Its Izar fork version selects a different SSZ schema.
        if (s.deposit_chain_id == 708091751 && s.start_of(Fork::Izar) == 0 &&
            s.version(Fork::Izar) == Bytes<4>{0xa0, 0x33, 0x50, 0x60}) {
            s.orb_devnet_2 = true;
            if (!config.contains("core_size"))
                s.core_size = 4096;
            s.ptc_size_izar = 64;
            s.attesting_set_limit = 32768;
            s.max_attestation_signatures_per_block = 1600;
            s.max_orbit_attestation_signatures_per_block = 96;
        }
        if (!config.contains("attester_slashings_disabled_epoch"))
            s.attester_slashings_disabled_epoch = legacy_pause(s);
        ensure(s.epochs[0] == 0 && std::is_sorted(s.epochs.begin(), s.epochs.end()),
               "invalid fork schedule");
    }
    if (s.orb_devnet_2)
        for (auto [name, member] : Spec::orbit_settings)
            if (auto it = config.find(std::string(name)); it != config.end())
                s.*member = number(it->second);
    for (auto [epoch, limit] : s.blob_schedule)
        ensure(limit <= s.max_blob_commitments_per_block, "blob limit exceeds commitment capacity");
    ensure(s.confirmation_byzantine_threshold <= 100, "invalid confirmation threshold");
    ensure(s.slot_duration_ms && s.slots_per_epoch && s.slots_per_historical_root &&
               s.epochs_per_historical_vector && s.epochs_per_slashings_vector &&
               s.sync_committee_size && s.epochs_per_sync_committee_period &&
               s.effective_balance_increment && s.hysteresis_quotient && s.slots_per_epoch <= 1024 &&
               s.shuffle_round_count <= 256,
           "invalid preset");
    if (s.start_of(Fork::Izar) != FAR_FUTURE)
        ensure(s.attesting_set_epochs == 3 && s.min_seed_lookahead == 1 && s.ptc_size_izar &&
                   s.core_size <= s.attesting_set_limit && s.orbit_size <= s.attesting_set_limit,
               "invalid Izar preset");
    if (s.orb_devnet_2) {
        ensure(s.core_size_cycle_epochs && s.core_size_hold_epochs &&
                   s.core_entry_churn_limit_quotient && s.activation_churn_limit_quotient_izar &&
                   s.churn_limit_quotient_gloas && s.consolidation_churn_limit_quotient &&
                   s.core_size <= s.attesting_set_limit - s.orbit_size,
               "invalid Orb 2 churn or cycle configuration");
        if (s.core_size_cycle_epochs > 1)
            ensure(s.core_size <= s.core_size_max &&
                       s.core_size_max <= s.attesting_set_limit - s.orbit_size &&
                       s.core_size % s.slots_per_epoch == 0 && s.core_size_max % s.slots_per_epoch == 0,
                   "invalid Orb 2 core size range");
    }
    return s;
}
} // namespace
Spec read_network(std::string_view yaml) {
    return parse(yaml, nullptr);
}
Spec read_network(std::string_view yaml, NetworkIdentity &identity) {
    return parse(yaml, nullptr, &identity);
}
void configure(Spec &s, const fs::path &path) {
    s = parse(text(path), &s);
}
} // namespace cl
