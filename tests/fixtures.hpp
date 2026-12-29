// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/io.hpp"
#include <yaml.h>
#include <json.hpp>
#include <charconv>
#include <iostream>
#include <memory>
namespace cl::fixtures {
using J = nlohmann::json;
using std::string;
inline J parse(yaml_document_t &doc, yaml_node_t *n, unsigned depth = 0) {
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
inline J yaml(const fs::path &file) {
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
inline u64 num(const J &value) {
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
} // namespace cl::fixtures
