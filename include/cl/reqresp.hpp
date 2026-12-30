// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "wire.hpp"
#include "types.hpp"
#include <set>
#include <variant>

namespace cl::rpc {
// A negotiated request failed framing, decoding or request validation.
// Transport, archive and peer compatibility failures are distinct.
struct InvalidRequest : Invalid {
    using Invalid::Invalid;
};

// A complete response header with an invalid context or declared SSZ size.
// Distinct from an interrupted stream even when no payload bytes were read.
struct InvalidResponseHeader : Invalid {
    using Invalid::Invalid;
};

enum class Protocol {
    StatusV1,
    StatusV2,
    Goodbye,
    Ping,
    MetadataV1,
    MetadataV2,
    MetadataV3,
    MetadataV4,
    BlocksByRangeV1,
    BlocksByRootV1,
    BlocksByRange,
    BlocksByRoot,
    BlocksByHead,
    BlobsByRange,
    BlobsByRoot,
    ColumnsByRange,
    ColumnsByRoot,
    PayloadsByRange,
    PayloadsByRoot,
    LightBootstrap,
    LightUpdates,
    LightFinality,
    LightOptimistic
};
std::string_view id(Protocol);
Protocol protocol(std::string_view);
bool has_context(Protocol);
struct PayloadBounds {
    u64 min, max;
};
// Success chunks only. The method determines whether the digest is present.
PayloadBounds response_bounds(Protocol, const Spec &, const Root &genesis, const Bytes<4> &digest);
// Verify the handshake against the wall clock and any locally finalized root
// known for the advertised epoch. A peer's head may still be behind a fork.
void check_peer(const Spec &, const Root &genesis, u64 current_epoch, const wire::Status &,
                std::optional<Root> known_finalized = {});

struct Range {
    u64 start{}, count{};
}; // slots, or periods for LightUpdates
struct Head {
    Root root{};
    u64 count{};
};
struct ColumnRange {
    Range slots{};
    std::vector<u64> columns;
};
using Roots = std::vector<Root>;
using Blobs = std::vector<BlobIdentifier>;
using Columns = std::vector<DataColumnsByRootIdentifier>;
using Parameters = std::variant<std::monostate, u64, wire::Status, wire::BlocksByRange, Range, Head,
                                Root, Roots, Blobs, ColumnRange, Columns>;
struct Request {
    Protocol method;
    Parameters params{};
    // The spec fork in effect at negotiation determines request limits.
    u64 limit(const Spec &) const;
    Buffer write(const Spec &) const;
    static Request read(const Spec &, Protocol, View);
};

struct Error {
    u8 code;
    Buffer message;
};
using Chunk = std::variant<Error, u64, wire::Status, wire::Metadata, SignedBeaconBlock, BlobSidecar,
                           DataColumnSidecar, SignedExecutionPayloadEnvelope, LightClientBootstrap,
                           LightClientUpdate, LightClientFinalityUpdate, LightClientOptimisticUpdate>;

// Optional outputs, updated only on a successfully accepted data chunk.
// The uncompressed size is bounded before decoding. The saved SSZ excludes
// the status, fork digest and Snappy framing and must not alias the input.
struct ReadOptions {
    usize *remaining = nullptr;
    Buffer *ssz = nullptr;
};

// One response direction per stream. Consume or produce complete chunks,
// checking their request association, schema, context, order and cardinality.
// The caller verifies application-level signatures, transitions and KZG proofs
// before trusting a returned chunk or consuming the next one.
class Response {
    Spec network;
    Root genesis;
    Request query;
    u64 maximum, count = 0;
    bool terminated = false;
    u64 last_slot = 0, last_index = 0;
    Root last_root{}, last_parent{};
    std::set<std::pair<Root, u64>> outstanding;
    void accept(const Spec &, const Chunk &);

  public:
    Response(const Spec &, const Root &genesis, Request);
    Chunk read(View &, ReadOptions = {});
    Buffer write(const Chunk &);
    void finish() const;
};
} // namespace cl::rpc
