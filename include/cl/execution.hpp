// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"
namespace cl {
std::vector<Buffer> encoded_requests(const Spec &, const ExecutionRequests &);
Root ordered_root(std::span<const View> values);
Root execution_hash(const Spec &, const NewPayloadRequest &);
} // namespace cl
