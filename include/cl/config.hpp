// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "io.hpp"

namespace cl {
// Static public identifiers only. Neither the YAML buffer nor the input path
// has to outlive the parser. Empty config_name means no known public name.
struct NetworkIdentity {
    std::string_view preset_base = "mainnet";
    std::string_view config_name = "mainnet";
};
Spec read_network(std::string_view yaml, NetworkIdentity &identity);
} // namespace cl
