// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/config.hpp"
#include <yaml.h>
#include <cctype>
#include <map>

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
} // namespace
} // namespace cl
