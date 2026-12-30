// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "io.hpp"
namespace cl {
std::string checked_beacon_base(const std::string &url, const char *error);
Buffer beacon_query(const std::string &url, bool binary = false, const std::string &body = {},
                    long timeout_ms = 45000);
void submit_izar_attestation(const std::string &url, View bytes, long timeout_ms);
} // namespace cl
