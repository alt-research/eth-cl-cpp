// SPDX-License-Identifier: GPL-3.0-only
// Wire containers from ethereum/builder-specs, pinned in tools/references.tsv.
#pragma once
#include "transition.hpp"
namespace cl::builder {
template <class T> struct Signed {
    T message{};
    Signature signature{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &, Self &x, V &v) {
        v(x.message, "message");
        v(x.signature, "signature");
    }
};
struct ValidatorRegistration {
    Address fee_recipient{};
    u64 gas_limit{}, timestamp{};
    Pubkey pubkey{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &, Self &x, V &v) {
        v(x.fee_recipient, "fee_recipient");
        v(x.gas_limit, "gas_limit");
        v(x.timestamp, "timestamp");
        v(x.pubkey, "pubkey");
    }
};
using SignedValidatorRegistration = Signed<ValidatorRegistration>;
inline void check_relay_fork(const Spec &s) {
    ensure(s.has(Fork::Bellatrix) && !s.has(Fork::Gloas), "unsupported relay fork");
}
struct Bid {
    ExecutionPayloadHeader header{};
    Seq<Pubkey, Shape::BlobCommitments> blob_kzg_commitments{};
    ExecutionRequests execution_requests{};
    Bytes<32> value{};
    Pubkey pubkey{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &s, Self &x, V &v) {
        check_relay_fork(s);
        v(x.header, "header");
        if (s.has(Fork::Deneb))
            v(x.blob_kzg_commitments, "blob_kzg_commitments");
        if (s.has(Fork::Electra))
            v(x.execution_requests, "execution_requests");
        v(x.value, "value");
        v(x.pubkey, "pubkey");
    }
};
using SignedBuilderBid = Signed<Bid>;

// Reuse the beacon body's fork-dependent ordering. Only the execution
// payload is replaced by its header. The signed tree root stays identical.
struct BlindedBody {
    BeaconBlockBody consensus{};
    ExecutionPayloadHeader execution_payload_header{};
    static constexpr bool progressive = false;
    template <class V, class H> struct Fields {
        V &visitor;
        H &header;
        void gap() { visitor.gap(); }
        template <class Field> void operator()(Field &value, const char *name) {
            if constexpr (std::is_same_v<std::remove_const_t<Field>, ExecutionPayload>)
                visitor(header, "execution_payload_header");
            else
                visitor(value, name);
        }
    };
    template <class Self, class V> static void visit(const Spec &s, Self &x, V &v) {
        check_relay_fork(s);
        Fields fields{v, x.execution_payload_header};
        BeaconBlockBody::visit(s, x.consensus, fields);
    }
};
// Hash a full block body using its freshly computed payload header without
// copying the body or its transaction lists into a wire container.
struct BlindedBodyView {
    const BeaconBlockBody &consensus;
    const ExecutionPayloadHeader &execution_payload_header;
    static constexpr bool progressive = BlindedBody::progressive;
    template <class Self, class V> static void visit(const Spec &s, Self &x, V &v) {
        BlindedBody::visit(s, x, v);
    }
};
struct BlindedBeaconBlock {
    u64 slot{}, proposer_index{};
    Root parent_root{}, state_root{};
    BlindedBody body{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &, Self &x, V &v) {
        v(x.slot, "slot");
        v(x.proposer_index, "proposer_index");
        v(x.parent_root, "parent_root");
        v(x.state_root, "state_root");
        v(x.body, "body");
    }
};
using SignedBlindedBeaconBlock = Signed<BlindedBeaconBlock>;
struct BlobsBundle {
    Seq<Pubkey, Shape::BlobCommitments> commitments{};
    Seq<Pubkey, Shape::BuilderProofs> proofs{};
    Seq<Seq<u8, Shape::Blob>, Shape::BlobCommitments> blobs{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &s, Self &x, V &v) {
        check_relay_fork(s);
        ensure(s.has(Fork::Deneb), "bundle before Deneb");
        v(x.commitments, "commitments");
        v(x.proofs, "proofs");
        v(x.blobs, "blobs");
    }
    // These are structure checks only. Verify KZG separately before using data.
    void check_layout(const Spec &s) const {
        check_relay_fork(s);
        ensure(s.has(Fork::Deneb) && blobs.size() == commitments.size() &&
                   blobs.size() <= s.max_blob_commitments_per_block,
               "wrong builder blob count");
        auto per_blob = s.has(Fork::Fulu) ? s.cells_per_ext_blob : 1;
        ensure(per_blob && proofs.size() == multiply(per_blob, blobs.size()),
               "wrong builder proof count");
    }
};
struct PayloadAndBlobs {
    ExecutionPayload execution_payload{};
    BlobsBundle blobs_bundle{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &, Self &x, V &v) {
        v(x.execution_payload, "execution_payload");
        v(x.blobs_bundle, "blobs_bundle");
    }
};
// Restore a signed block without altering the signed message. This does not
// check the proposer signature, execution validity or sidecar availability.
inline SignedBeaconBlock unblind(const Spec &s, const SignedBlindedBeaconBlock &block,
                                 ExecutionPayload payload) {
    check_relay_fork(s);
    const auto &b = block.message;
    ensure(b.body.execution_payload_header == execution_header(s, payload),
           "builder payload differs from signed header");
    SignedBeaconBlock result;
    result.message = {.slot = b.slot,
                      .proposer_index = b.proposer_index,
                      .parent_root = b.parent_root,
                      .state_root = b.state_root,
                      .body = b.body.consensus};
    result.message.body.execution_payload = std::move(payload);
    result.signature = block.signature;
    return result;
}
struct RequestAuth {
    Seq<u8, Shape::BuilderAuthData> data{};
    u64 slot{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &s, Self &x, V &v) {
        ensure(s.fork == Fork::Gloas, "unsupported builder auth fork");
        v(x.data, "data");
        v(x.slot, "slot");
    }
};
using SignedBuilderRequestAuth = Signed<RequestAuth>;
struct Preferences {
    u64 max_execution_payment{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &s, Self &x, V &v) {
        ensure(s.fork == Fork::Gloas, "unsupported preferences fork");
        v(x.max_execution_payment, "max_execution_payment");
    }
};
struct PreferencesRequest {
    Preferences preferences{};
    SignedBuilderRequestAuth auth{};
    static constexpr bool progressive = false;
    template <class Self, class V> static void visit(const Spec &, Self &x, V &v) {
        v(x.preferences, "preferences");
        v(x.auth, "auth");
    }
};
} // namespace cl::builder
