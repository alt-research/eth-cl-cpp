// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "io.hpp"
namespace cl {
std::string checked_beacon_base(const std::string &url, const char *error);
Buffer beacon_query(const std::string &url, bool binary = false, const std::string &body = {},
                    long timeout_ms = 45000);
Buffer beacon_columns(const std::string &base, const Root &, std::span<const u64> indices,
                      usize limit, long timeout_ms);
Buffer beacon_blobs(const std::string &base, const Root &, usize limit,
                    std::span<const Root> versioned_hashes = {});
void submit_izar_attestation(const std::string &url, View bytes, long timeout_ms);
} // namespace cl
