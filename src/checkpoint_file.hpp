// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/node.hpp"

namespace cl {
// Keep the serialized post-state on the destination filesystem until
// verification of the whole range has succeeded.
class CheckpointFile {
    fs::path path;
    std::string tmp;

  public:
    CheckpointFile(const fs::path &, const Spec &, const BeaconState &);
    CheckpointFile(const CheckpointFile &) = delete;
    CheckpointFile &operator=(const CheckpointFile &) = delete;
    ~CheckpointFile();
    void publish(bool exclusive);
};
} // namespace cl
