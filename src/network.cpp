// SPDX-License-Identifier: GPL-3.0-only
#include "cl/node.hpp"
#include "block_spool.hpp"
#include "cl/build_payload.hpp"
#include "cl/get_blobs.hpp"
#include "cl/light.hpp"
#include "cl/beacon_http.hpp"
#include "cl/execution.hpp"
#include "http.hpp"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <json.hpp>
#include <atomic>
#include <charconv>
#include <cctype>
#include <chrono>
#include <ctime>
#include <cstdio>
#include <exception>
#include <future>
#include <iostream>
#include <memory>
#include <thread>

namespace cl {
namespace {
using Json = nlohmann::json;
std::string b64url(View input) {
    std::string s(4 * ceil_div(input.size(), 3) + 1, '\0');
    int n =
        EVP_EncodeBlock(reinterpret_cast<unsigned char *>(s.data()), input.data(), int(input.size()));
    ensure(n >= 0, "JWT encoding failed");
    s.resize(n);
    while (!s.empty() && s.back() == '=')
        s.pop_back();
    std::replace(s.begin(), s.end(), '+', '-');
    std::replace(s.begin(), s.end(), '/', '_');
    return s;
}
std::string authorization(View secret) {
    auto claims = Json{{"iat", std::time(nullptr)}}.dump();
    std::string msg = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
                      b64url({reinterpret_cast<const u8 *>(claims.data()), claims.size()});
    Root mac;
    unsigned size = 0;
    ensure(HMAC(EVP_sha256(), secret.data(), int(secret.size()),
                reinterpret_cast<const u8 *>(msg.data()), msg.size(), mac.data(), &size) &&
               size == 32,
           "JWT signing failed");
    return "Authorization: Bearer " + msg + "." + b64url(mac);
}
std::string quantity(u64 value) {
    char bytes[16];
    auto last = std::to_chars(bytes, bytes + 16, value, 16);
    return "0x" + std::string(bytes, last.ptr);
}
std::string big_quantity(Root value) {
    std::reverse(value.begin(), value.end());
    auto bytes = hex(value);
    auto first = bytes.find_first_not_of('0', 2);
    return first == bytes.npos ? "0x0" : "0x" + bytes.substr(first);
}
Json withdrawals_json(const Seq<Withdrawal, Shape::Withdrawals> &withdrawals) {
    auto out = Json::array();
    for (auto &w : withdrawals)
        out.push_back({{"index", quantity(w.index)},
                       {"validatorIndex", quantity(w.validator_index)},
                       {"address", hex(w.address)},
                       {"amount", quantity(w.amount)}});
    return out;
}
Json payload_json(const Spec &s, const ExecutionPayload &p) {
    Json data{
        {"parentHash", hex(p.parent_hash)},        {"feeRecipient", hex(p.fee_recipient)},
        {"stateRoot", hex(p.state_root)},          {"receiptsRoot", hex(p.receipts_root)},
        {"logsBloom", hex(p.logs_bloom)},          {"prevRandao", hex(p.prev_randao)},
        {"blockNumber", quantity(p.block_number)}, {"gasLimit", quantity(p.gas_limit)},
        {"gasUsed", quantity(p.gas_used)},         {"timestamp", quantity(p.timestamp)},
        {"extraData", hex(p.extra_data.items())},  {"baseFeePerGas", big_quantity(p.base_fee_per_gas)},
        {"blockHash", hex(p.block_hash)},          {"transactions", Json::array()}};
    for (const auto &tx : p.transactions)
        data["transactions"].push_back(hex(tx.items()));
    if (s.has(Fork::Capella))
        data["withdrawals"] = withdrawals_json(p.withdrawals);
    if (s.has(Fork::Deneb)) {
        data["blobGasUsed"] = quantity(p.blob_gas_used);
        data["excessBlobGas"] = quantity(p.excess_blob_gas);
    }
    if (s.has(Fork::Gloas)) {
        data["blockAccessList"] = hex(p.block_access_list.items());
        data["slotNumber"] = quantity(p.slot_number);
    }
    return data;
}
Json request_params(const Spec &s, const NewPayloadRequest &req) {
    Json params = Json::array({payload_json(s, req.execution_payload)});
    if (s.has(Fork::Deneb)) {
        auto hashes = Json::array();
        for (auto &hash : req.versioned_hashes)
            hashes.push_back(hex(hash));
        params.push_back(std::move(hashes));
        params.push_back(hex(req.parent_beacon_block_root));
    }
    if (s.has(Fork::Electra)) {
        auto out = Json::array();
        for (const auto &data : encoded_requests(s, req.execution_requests))
            out.push_back(hex(data));
        params.push_back(std::move(out));
    }
    return params;
}
bool valid_hash(const Json &status, const Root &expected) {
    auto &value = status.at("latestValidHash").get_ref<const std::string &>();
    return value.size() == 66 && value.starts_with("0x") &&
           (!status.contains("validationError") || status.at("validationError").is_null()) &&
           std::ranges::equal(unhex(value), expected);
}
struct Engine {
    enum class Use { Import, Build, BlobPool };
    Http http;
    std::string url;
    Buffer secret;
    u64 id = 0;
    std::vector<std::string> methods;
    std::optional<u64> bogota_time;
    bool bogota(const Spec &s, u64 timestamp) const {
        // Both Orb networks activate Bogotá at genesis. Only Orb 1 needs
        // compatibility with the original Amsterdam-only eth-cpp.
        if (bogota_time)
            return timestamp >= *bogota_time;
        if (s.orb_devnet_2 && s.has(Fork::Izar))
            return true;
        return s.deposit_chain_id == 708091751 && s.has(Fork::Izar) &&
               s.version(Fork::Izar) == Bytes<4>{0xa0, 0x88, 0x22, 0x95} &&
               s.start_of(Fork::Izar) == 0 && supports("engine_newPayloadV6");
    }
    int payload_version(const Spec &s, u64 timestamp) const {
        return bogota(s, timestamp)   ? 6
               : s.has(Fork::Gloas)   ? 5
               : s.has(Fork::Electra) ? 4
               : s.has(Fork::Deneb)   ? 3
               : s.has(Fork::Capella) ? 2
                                      : 1;
    }
    bool supports(const std::string &method) const {
        return std::find(methods.begin(), methods.end(), method) != methods.end();
    }
    Json call(const std::string &method, Json params, long timeout_ms = 45000) {
        ++id;
        auto body =
            Json{{"id", id}, {"jsonrpc", "2.0"}, {"method", method}, {"params", std::move(params)}}
                .dump();
        Buffer response;
        try {
            response = http.request(url, false, body, authorization(secret), false, timeout_ms);
        } catch (const std::runtime_error &error) {
            throw std::runtime_error(method + " failed with a " + std::to_string(timeout_ms) +
                                     " ms deadline (" + error.what() + ")");
        }
        auto reply = Json::parse(response);
        ensure(reply.at("jsonrpc") == "2.0" && reply.at("id").is_number_unsigned() &&
                   reply.at("id") == id,
               "unexpected Engine API response");
        if (reply.contains("error")) {
            const auto &error = reply.at("error");
            ensure(!reply.contains("result") && error.at("code").is_number_integer(),
                   "malformed Engine API error");
            throw std::runtime_error(method + " failed with RPC code " +
                                     std::to_string(error.at("code").get<int>()));
        }
        return std::move(reply.at("result"));
    }
    explicit Engine(const Options &opts, Use use = Use::Import)
        : url(opts.engine), bogota_time(opts.bogota_time) {
        std::string input;
        try {
            input = text(opts.secret);
        } catch (const std::exception &) {
            throw Invalid("cannot read Engine API secret");
        }
        while (!input.empty() && std::isspace(static_cast<unsigned char>(input.back())))
            input.pop_back();
        secret = unhex(input);
        ensure(secret.size() == 32, "expected 32-byte Engine API secret");
        Json ours = Json::array();
        if (use == Use::BlobPool) {
            for (int version = 1; version <= 4; ++version)
                ours.push_back("engine_getBlobsV" + std::to_string(version));
        } else {
            for (int version = 1; version <= 6; ++version)
                ours.push_back("engine_newPayloadV" + std::to_string(version));
            if (opts.update_forkchoice || use == Use::Build)
                for (int version = 1; version <= 5; ++version)
                    ours.push_back("engine_forkchoiceUpdatedV" + std::to_string(version));
            if (use == Use::Build)
                ours.push_back("engine_getPayloadV6");
        }
        const auto their = call("engine_exchangeCapabilities", Json::array({ours}),
                                use == Use::BlobPool ? 1000 : 45000);
        ensure(their.is_array(), "expected Engine API capabilities array");
        for (const auto &item : their) {
            ensure(item.is_string(), "expected Engine API method name");
            methods.push_back(item.get<std::string>());
        }
    }
};
} // namespace
BlobPool::BlobPool(const Options &opts) {
    auto client = std::make_shared<Engine>(opts, Engine::Use::BlobPool);
    for (unsigned v = 1; v <= 4; ++v)
        available[v] = client->supports("engine_getBlobsV" + std::to_string(v));
    query = [client](unsigned v, std::span<const Root> ids, const Bytes<16> &mask) {
        auto method = "engine_getBlobsV" + std::to_string(v);
        ensure(v >= 1 && v <= 4 && client->supports(method), "unsupported Engine blob method");
        Json hashes = Json::array();
        for (auto &id : ids)
            hashes.push_back(hex(id));
        Json params = Json::array({std::move(hashes)});
        if (v == 4)
            params.push_back(hex(mask));
        return client->call(method, std::move(params), 1000);
    };
}
build_detail::Session build_detail::start(const Options &opts, const Spec &s, const PayloadBuild &a) {
    auto client = std::make_shared<Engine>(opts, Engine::Use::Build);
    for (auto name : {"engine_forkchoiceUpdatedV5", "engine_getPayloadV6", "engine_newPayloadV6"})
        ensure(client->supports(name), "missing Bogota payload construction capability");
    Json choice{{"headBlockHash", hex(a.head)},
                {"safeBlockHash", hex(a.safe)},
                {"finalizedBlockHash", hex(a.finalized)}};
    auto listed = Json::array();
    for (auto &tx : a.inclusion_list)
        listed.push_back(hex(tx));
    Json attrs{{"timestamp", quantity(a.timestamp)},
               {"prevRandao", hex(a.prev_randao)},
               {"suggestedFeeRecipient", hex(a.fee_recipient)},
               {"withdrawals", withdrawals_json(a.withdrawals)},
               {"parentBeaconBlockRoot", hex(a.parent_beacon_root)},
               {"slotNumber", quantity(a.slot)},
               {"targetGasLimit", quantity(a.target_gas_limit)},
               {"inclusionListTransactions", listed}};
    auto response = client->call("engine_forkchoiceUpdatedV5",
                                 Json::array({std::move(choice), std::move(attrs), nullptr}), 8000);
    const auto &status = response.at("payloadStatus");
    ensure(status.at("status") == "VALID" && valid_hash(status, a.head) &&
               status.at("inclusionListSatisfied") == true,
           "invalid payload build fork choice");
    auto &id = response.at("payloadId").get_ref<const std::string &>();
    ensure(id.size() == 18 && id.starts_with("0x") && unhex(id).size() == 8, "invalid payload ID");
    auto built = client->call("engine_getPayloadV6", Json::array({id}), 1000);
    return {std::move(built), [client, s, listed = std::move(listed)](const NewPayloadRequest &req) {
                auto params = request_params(s, req);
                params.push_back(listed);
                auto reply = client->call("engine_newPayloadV6", std::move(params), 6000);
                ensure(reply.at("status") == "VALID" &&
                           valid_hash(reply, req.execution_payload.block_hash) &&
                           reply.at("inclusionListSatisfied") == true,
                       "built payload rejected by execution engine");
            }};
}
Buffer beacon_query(const std::string &url, bool binary, const std::string &body, long timeout_ms) {
    thread_local Http client;
    return client.request(url, binary, body, {}, false, timeout_ms);
}
Buffer beacon_columns(const std::string &base, const Root &root, std::span<const u64> indices,
                      usize limit, long timeout_ms) {
    ensure(!indices.empty() && indices.size() <= follow_column_count && limit &&
               limit <= (64u << 20), "invalid column request bounds");
    auto url = base + "/eth/v1/debug/beacon/data_column_sidecars/" + hex(root);
    for (usize i = 0; i < indices.size(); ++i) {
        ensure(indices[i] < follow_column_limit && (!i || indices[i] > indices[i - 1]),
               "invalid column request order");
        url += i ? "," : "?indices=";
        url += std::to_string(indices[i]);
    }
    thread_local Http client;
    return client.request(url, true, {}, {}, false, timeout_ms, nullptr, limit);
}
Buffer beacon_blobs(const std::string &base, const Root &root, usize limit,
                    std::span<const Root> versioned_hashes) {
    ensure(limit && limit <= (64u << 20), "invalid blob request bounds");
    auto url = base + "/eth/v1/beacon/blobs/" + hex(root);
    ensure(versioned_hashes.size() <= 6, "too many blob filters");
    for (usize i = 0; i < versioned_hashes.size(); ++i) {
        url += i ? "," : "?versioned_hashes=";
        url += hex(versioned_hashes[i]);
    }
    thread_local Http client;
    return client.request(url, true, {}, {}, false, 45000, nullptr, limit);
}
void submit_izar_attestation(const std::string &url, View bytes, long timeout_ms) {
    ensure(!bytes.empty(), "empty attestation");
    Http client;
    client.request(url, false, std::string(bytes.begin(), bytes.end()), {}, true, timeout_ms);
}
void check_engine_checkpoint(const Options &opts, const Spec &s, const ExecutionPayloadHeader &h) {
    ensure(s.has(Fork::Bellatrix) && !s.has(Fork::Gloas) && h.block_hash != Root{},
           "expected a merged Bellatrix through Fulu execution checkpoint");
    // Match canonical byte widths and quantity encodings, allowing uppercase hex digits.
    auto matches = [](const Json &field, const std::string &expected) {
        if (!field.is_string())
            return false;
        const auto &value = field.get_ref<const std::string &>();
        return value.starts_with("0x") &&
               std::ranges::equal(value, expected,
                                  [](unsigned char a, char b) { return std::tolower(a) == b; });
    };
    // Never propagate a path, authentication data or provider-controlled error body.
    const char *failure = "Engine authentication or capability exchange failed";
    try {
        Engine client(opts);
        auto method = "engine_newPayloadV" + std::to_string(client.payload_version(s, h.timestamp));
        ensure(client.supports(method), "execution client did not advertise required payload version");
        failure = "Engine chain ID query failed";
        ensure(matches(client.call("eth_chainId", Json::array()), quantity(s.deposit_chain_id)),
               "execution chain ID mismatch");
        failure = "Engine checkpoint block query failed";
        const auto hash = hex(h.block_hash);
        auto block = client.call("eth_getBlockByHash", Json::array({hash, false}));
        ensure(!block.is_null(), "execution checkpoint block unavailable");
        ensure(block.is_object() && matches(block.at("hash"), hash) &&
                   matches(block.at("number"), quantity(h.block_number)) &&
                   matches(block.at("timestamp"), quantity(h.timestamp)) &&
                   block.contains("gasUsed") && matches(block.at("gasUsed"), quantity(h.gas_used)) &&
                   matches(block.at("parentHash"), hex(h.parent_hash)) &&
                   matches(block.at("stateRoot"), hex(h.state_root)) &&
                   matches(block.at("receiptsRoot"), hex(h.receipts_root)),
               "execution checkpoint header mismatch");

        // A lookup by hash also finds retained side branches. Check the
        // canonical height separately so that an orphan is distinguishable
        // from missing state, even when both lookups by hash would succeed.
        failure = "Engine canonical checkpoint query failed";
        auto canonical =
            client.call("eth_getBlockByNumber", Json::array({quantity(h.block_number), false}));
        ensure(!canonical.is_null(), "execution checkpoint height unavailable on canonical chain");
        ensure(canonical.is_object() && matches(canonical.at("number"), quantity(h.block_number)) &&
                   canonical.at("hash").is_string(),
               "invalid canonical execution header");
        ensure(matches(canonical.at("hash"), hash), "execution checkpoint block is not canonical");

        // State may have been pruned or fork choice may have changed since
        // the height lookup. Bind the state read to this exact canonical hash.
        failure = "execution checkpoint state query failed";
        Json selector{{"blockHash", hash}, {"requireCanonical", true}};
        auto code = client.call("eth_getCode", Json::array({hex(s.deposit_contract_address), selector}));
        ensure(code.is_string(), "invalid execution checkpoint code");
        const auto &bytes = code.get_ref<const std::string &>();
        ensure(bytes.starts_with("0x") && bytes.size() % 2 == 0 &&
                   std::all_of(bytes.begin() + 2, bytes.end(),
                               [](unsigned char c) { return std::isxdigit(c); }),
               "invalid execution checkpoint code");
        std::cout << "execution_checkpoint matched chain_id " << s.deposit_chain_id << " block_number "
                  << h.block_number << " block_hash " << hash << " state_root " << hex(h.state_root)
                  << " timestamp " << h.timestamp << " payload_method " << method << "\n";
    } catch (const Invalid &) {
        throw;
    } catch (const std::exception &) {
        throw Invalid(failure);
    }
}
Execution engine_client(const Options &opts, bool report, NotifyForkchoice *notify) {
    ensure(opts.payload_retries <= Options::max_payload_retries, "invalid Engine retry count");
    const auto timeout = opts.forkchoice_timeout_ms.value_or(45000);
    ensure(timeout && timeout <= Options::max_forkchoice_timeout_ms,
           "invalid Engine fork choice deadline");
    auto client = std::make_shared<Engine>(opts);
    if (report)
        for (const auto &method : client->methods)
            std::cout << method << "\n";
    if (notify)
        *notify = [client, timeout](const Spec &s, const ForkchoiceUpdate &choice) {
            int version = client->bogota(s, choice.timestamp) ? 5
                          : s.has(Fork::Gloas)                ? 4
                          : s.has(Fork::Deneb)                ? 3
                          : s.has(Fork::Capella)              ? 2
                                                              : 1;
            auto method = "engine_forkchoiceUpdatedV" + std::to_string(version);
            ensure(std::find(client->methods.begin(), client->methods.end(), method) !=
                       client->methods.end(),
                   "execution client lacks required forkchoice version");
            Json state = {{"headBlockHash", hex(choice.head)},
                          {"safeBlockHash", hex(choice.safe)},
                          {"finalizedBlockHash", hex(choice.finalized)}};
            auto params = Json::array({std::move(state), nullptr});
            if (version >= 4)
                params.push_back(nullptr);
            const auto reply = client->call(method, std::move(params), timeout);
            const auto &status = reply.at("payloadStatus");
            ensure(reply.at("payloadId").is_null() && status.at("status") == "VALID",
                   "execution engine rejected fork choice");
            ensure(valid_hash(status, choice.head), "fork choice hash mismatch");
            if (version == 5)
                ensure(status.at("inclusionListSatisfied") == true,
                       "fork choice inclusion list not satisfied");
        };
    return [client, retries = opts.payload_retries](const Spec &s, const NewPayloadRequest &req) {
        int v = client->payload_version(s, req.execution_payload.timestamp);
        ensure(v != 6 || s.has(Fork::Gloas), "Bogota requires an Amsterdam payload");
        auto method = "engine_newPayloadV" + std::to_string(v);
        ensure(std::find(client->methods.begin(), client->methods.end(), method) !=
                   client->methods.end(),
               "execution client did not advertise required payload version");
        auto submit = [&] {
            auto params = request_params(s, req);
            // Historical imports have no locally collected proposer inclusion list.
            if (v == 6)
                params.push_back(Json::array());
            return client->call(method, std::move(params));
        };
        auto status = submit();
        for (unsigned i = 0; i < retries; ++i) {
            const auto &verdict = status.at("status");
            if (verdict != "SYNCING" && verdict != "ACCEPTED")
                break;
            // Neither response authorizes an optimistic transition. Only retry a
            // complete pending verdict, on this same connection's Engine endpoint.
            ensure(status.contains("latestValidHash") && status.at("latestValidHash").is_null() &&
                       status.contains("validationError") && status.at("validationError").is_null(),
                   "malformed pending payload status");
            std::this_thread::sleep_for(std::chrono::milliseconds(250u << i));
            status = submit();
        }
        ensure(status.at("status") == "VALID", "execution engine did not return VALID");
        if (v == 6)
            ensure(status.at("inclusionListSatisfied") == true, "payload inclusion list not satisfied");
        ensure(valid_hash(status, req.execution_payload.block_hash), "engine hash mismatch");
    };
}
static std::string strip_slashes(std::string base) {
    while (!base.empty() && base.back() == '/')
        base.pop_back();
    return base;
}

std::string checked_beacon_base(const std::string &url, const char *error) {
    ensure((url.starts_with("http://") || url.starts_with("https://")) && url.size() <= 2048 &&
               url.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                     "0123456789-._~:/[]") == std::string::npos,
           error);
    auto first = url.find("://") + 3;
    auto end = url.find('/', first);
    auto authority = std::string_view(url).substr(first, end - first);
    ensure(!authority.empty() && !authority.ends_with(':'), error);
    ensure(!url.ends_with("/.") && !url.ends_with("/..") && url.find("/./") == url.npos &&
               url.find("/../") == url.npos,
           error);
    // Parse with the same URL implementation as the transfer. Disallow
    // credentials, query/fragment, and path normalization surprises.
    std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> parsed(curl_url(), curl_url_cleanup);
    ensure(parsed && curl_url_set(parsed.get(), CURLUPART_URL, url.c_str(), CURLU_DISALLOW_USER) ==
                         CURLUE_OK,
           error);
    char *raw = nullptr;
    ensure(curl_url_get(parsed.get(), CURLUPART_URL, &raw, CURLU_NO_DEFAULT_PORT) == CURLUE_OK,
           error);
    std::unique_ptr<char, decltype(&curl_free)> guard(raw, curl_free);
    auto base = strip_slashes(raw);
    auto slash = base.find('/', first);
    ensure(!std::string_view(base).substr(first, slash - first).ends_with(":0"), error);
    for (auto i = first; i < std::min(slash, base.size()); ++i)
        if (base[i] >= 'A' && base[i] <= 'Z')
            base[i] += 'a' - 'A';
    return base;
}

std::vector<std::string> checked_follow_sources(const Options &opts) {
    if (opts.fallback_sources.empty())
        return {strip_slashes(opts.source)};
    ensure(opts.by_root && !opts.source.empty(),
           "--fallback-source requires by-root follow with a primary source");
    ensure(opts.fallback_sources.size() <= Options::max_fallback_sources,
           "too many --fallback-source URLs");
    std::vector<std::string> bases;
    auto add = [&](const std::string &url) {
        auto base = checked_beacon_base(url, "invalid HTTP(S) base URL for --fallback-source");
        ensure(!opts.source.starts_with("https://") || base.starts_with("https://"),
               "--fallback-source cannot downgrade HTTPS");
        ensure(std::ranges::find(bases, base) == bases.end(), "duplicate --fallback-source");
        bases.push_back(std::move(base));
    };
    add(opts.source);
    for (const auto &peer : opts.fallback_sources)
        add(peer);
    return bases;
}
namespace {
// Only the fixed slot and parent fields are inspected during retrieval.
// The ordinary signed transition authenticates the full SSZ before persistence.
struct Link {
    u64 slot;
    Root parent;
};
Link block_link(const Spec &s, View raw) {
    const auto at = offset_at(raw, 0);
    auto slot = read_slot(raw, at);
    auto fork = s.fork_at(slot / s.slots_per_epoch);
    auto prefix = 4 + (fork == Fork::Izar ? sizeof(PqSignature) : sizeof(Signature));
    ensure(at == prefix && raw.size() >= prefix + 48, "invalid signed block prefix");
    return {slot, chunk(raw.subspan(prefix + 16, 32))};
}
// A fixed ring keeps each curl handle exclusive to one request. Its
// future joins before handle destruction, including on validation errors.
struct Download {
    Http client;
    std::future<Buffer> result;
};
// Numeric lookups can put consecutive downloads on the wire together, but
// they can also return a sibling. Only the selected child's parent root can
// authenticate the message. Signatures are checked later in the forward pass.
class AncestryHints {
    struct Entry {
        Download worker;
        u64 slot = 0;
    };
    const std::string &blocks;
    const u64 lower;
    std::vector<Entry> ring;
    usize misses = 0;

  public:
    usize hits = 0, fallbacks = 0;
    AncestryHints(const std::string &path, u64 lower, usize width)
        : blocks(path), lower(lower), ring(width == 1 ? 0 : width) {}

    Buffer read(const Spec &network, u64 child, bool tip, const Root &expected,
                std::optional<SignedBeaconBlock> &decoded) {
        if (ring.empty() || child <= lower || child - lower == 1)
            return {};
        // The first request is always by root and counts towards the window.
        // A skipped slot can move the window by more than one position.
        const usize count = std::min<u64>(child - lower - 1, ring.size() - usize(tip));
        for (usize i = 1; i <= count; ++i) {
            auto slot = child - i;
            auto &entry = ring[slot % ring.size()];
            if (entry.slot == slot)
                continue;
            auto &worker = entry.worker;
            // Join a displaced speculative read before reusing its curl handle.
            worker.result = {};
            entry.slot = slot;
            auto uri = blocks + std::to_string(slot);
            worker.result = std::async(std::launch::async, [&client = worker.client, uri] {
                return client.request(uri, true);
            });
        }
        if (tip)
            return {};
        const auto slot = child - 1;
        Buffer raw;
        try {
            raw = ring[slot % ring.size()].worker.result.get();
        } catch (const std::runtime_error &) {
            // A slot endpoint failure says nothing about the by-root endpoint.
        }
        if (!raw.empty()) {
            try {
                if (block_link(network, raw).slot == slot) {
                    auto fork = network.at(network.fork_at(slot / network.slots_per_epoch));
                    auto block = decode<SignedBeaconBlock>(fork, raw);
                    if (hash_tree_root(fork, block.message) == expected) {
                        decoded.emplace(std::move(block));
                        ++hits;
                        misses = 0;
                        return raw;
                    }
                }
            } catch (const Invalid &) {
                // Malformed hints are discarded before the authoritative read.
            }
        }
        ++fallbacks;
        if (++misses == ring.size())
            ring.clear();
        return {};
    }
    void finish() {
        ring.clear();
        if (hits || fallbacks)
            std::cout << "ancestry_hits " << hits << " ancestry_fallbacks " << fallbacks << "\n";
    }
};
// Workers may finish during error unwinding. Hold these counters through
// their last read and report once per advance, including a failed attempt.
struct FallbackStats {
    std::atomic<usize> attempts{}, downloads{};
    void report() {
        if (auto count = attempts.exchange(0))
            std::fprintf(stderr, "fallback_attempts %zu fallback_downloads %zu\n", count,
                         downloads.exchange(0));
    }
    ~FallbackStats() { report(); }
};
struct RootEndpoint {
    std::shared_ptr<FallbackStats> stats;
    std::vector<std::string> paths;
    std::string query;
    bool retry;
    RootEndpoint(const std::vector<std::string> &bases, const char *route,
                 const std::shared_ptr<FallbackStats> &stats, bool retry)
        : stats(stats), retry(retry) {
        for (const auto &base : bases)
            paths.push_back(base + route);
    }
    const std::string &primary() const { return paths.front(); }
    // A peer may supply bytes for this root, never a header or a slot hint.
    // Return the first 200 *unchanged*. Decoding or verification failures
    // propagate to the caller without trying another peer.
    Buffer read(Http &http, const Root &root) const {
        const auto suffix = hex(root) + query;
        if (!retry && paths.size() == 1)
            return http.request(primary() + suffix, true);
        using namespace std::chrono;
        const auto deadline = steady_clock::now() + seconds(45);
        const long slice = 45000L / long(paths.size());
        auto get = [&](usize i, long timeout) {
            if (i)
                ++stats->attempts;
            auto raw = http.request(paths[i] + suffix, true, {}, {}, false, timeout, nullptr,
                                    64u << 20, retry);
            if (i && !raw.empty())
                ++stats->downloads;
            return raw;
        };
        std::exception_ptr unavailable;
        std::optional<usize> failed;
        for (usize i = 0; i < paths.size(); ++i) {
            try {
                auto raw = get(i, slice);
                if (!raw.empty())
                    return raw;
            } catch (const Http::RootServerError &) {
                if (!failed)
                    failed = i;
                unavailable = std::current_exception();
            } catch (const Http::Unavailable &) {
                unavailable = std::current_exception();
            }
        }
        // Prefer a healthy alternate to waiting. Only repeat this GET, never
        // the transition or any Engine call that preceded it.
        if (failed) {
            for (auto delay : {250, 750}) {
                if (steady_clock::now() + milliseconds(delay) >= deadline)
                    break;
                std::this_thread::sleep_for(milliseconds(delay));
                auto left = duration_cast<milliseconds>(deadline - steady_clock::now()).count();
                if (left <= 0)
                    break;
                std::fprintf(stderr, "retry_root %s source %zu after %dms\n", hex(root).c_str(),
                             *failed, delay);
                try {
                    auto raw = get(*failed, std::min(slice, long(left)));
                    if (raw.empty())
                        break;
                    return raw;
                } catch (const Http::RootServerError &) {
                    unavailable = std::current_exception();
                }
            }
        }
        // Only unanimous 404 can defer an unselected terminal envelope.
        if (unavailable)
            std::rethrow_exception(unavailable);
        return {};
    }
};
struct PlannedRead {
    u64 slot;
    Root root;
};
// Keep at most one live request per HTTP handle. The verifier consumes the
// results in chain order, even if later envelopes or columns arrive first.
class OrderedDownloads {
    std::vector<PlannedRead> jobs;
    std::vector<Download> workers;
    RootEndpoint endpoint;
    usize next = 0;
    void start(usize index) {
        if (index >= jobs.size())
            return;
        auto &worker = workers[index % workers.size()];
        worker.result = std::async(std::launch::async,
                                   [&client = worker.client, source = endpoint,
                                    root = jobs[index].root] { return source.read(client, root); });
    }

  public:
    OrderedDownloads(std::vector<PlannedRead> plan, usize window, const RootEndpoint &url)
        : jobs(std::move(plan)), workers(std::min(window, jobs.size())), endpoint(url) {
        std::ranges::reverse(jobs);
        for (usize i = 0; i < workers.size(); ++i)
            start(i);
    }
    Buffer receive(u64 slot, const Root &root) {
        ensure(next < jobs.size() && jobs[next].slot == slot && jobs[next].root == root,
               "download plan disagrees with chain");
        auto bytes = workers[next % workers.size()].result.get();
        start(next + workers.size());
        ++next;
        return bytes;
    }
    bool done() const { return next == jobs.size(); }
    bool pending_only(u64 slot, const Root &root) const {
        return next + 1 == jobs.size() && jobs[next].slot == slot && jobs[next].root == root;
    }
};
struct Prefetch {
    std::shared_ptr<OrderedDownloads> envelopes, columns;
};
// Chain asks for a nonterminal envelope only after the child selected that
// bid. At the target itself a 404 must still defer the decision to a later
// child. Only binary HTTP 404 returns an empty buffer; every other error throws.
FetchEnvelope envelope_reader(std::shared_ptr<Http> http, const RootEndpoint &endpoint, bool retry,
                              u64 end, std::shared_ptr<OrderedDownloads> queue = {}) {
    return [http = std::move(http), endpoint, retry, end, queue = std::move(queue)](u64 slot,
                                                                                    const Root &root) {
        // Consume each planned read once. Its worker may already be handling
        // the next ring entry, so use the synchronous handle for all retries.
        auto data = queue ? queue->receive(slot, root) : endpoint.read(*http, root);
        if (retry && slot < end && data.empty()) {
            for (auto delay : {250, 750, 2000}) {
                std::cerr << "retry_envelope " << slot << " " << hex(root) << " after " << delay
                          << "ms\n";
                std::this_thread::sleep_for(std::chrono::milliseconds(delay));
                // Keep the retry budget independent of peer count.
                data = http->request(endpoint.primary() + hex(root), true);
                if (!data.empty())
                    break;
            }
        }
        return data;
    };
}
// Resolve the advertised root's ancestry before applying any blocks. Spool
// transient bytes to an anonymous file so a long range has bounded memory.
Prefetch follow_roots(Chain &chain, const Options &opts, const std::shared_ptr<Http> &http,
                      const RootEndpoint &blocks, u64 end, const std::string &target,
                      const RootEndpoint &envelopes, const RootEndpoint &columns, Buffer *tip) {
    const auto anchor = chain.step.state.slot;
    if (end == anchor)
        return {};
    auto bytes = unhex(target);
    ensure(bytes.size() == 32, "invalid finalized block root");
    auto root = chunk(bytes);
    BlockSpool history;
    std::vector<PlannedRead> envelope_plan, column_plan;
    std::optional<Root> selected;
    const auto envelope_window = opts.envelope_prefetch.value_or(1);
    const auto column_window = opts.column_prefetch.value_or(1);
    auto plan = [&](u64 slot, const Root &root, const ExecutionPayloadBid &bid) {
        if (envelope_window > 1)
            envelope_plan.push_back({slot, root});
        if (column_window > 1 && !bid.blob_kzg_commitments.empty())
            column_plan.push_back({slot, root});
    };
    AncestryHints hints(blocks.primary(), std::max(anchor, opts.resume_after),
                        opts.ancestry_prefetch.value_or(1));
    u64 child = end;
    while (root != chain.head) {
        ensure(history.size() < 65536 && child > anchor, "finalized ancestry does not reach checkpoint");
        std::optional<SignedBeaconBlock> decoded;
        auto raw = hints.read(chain.step.s, child, history.empty(), root, decoded);
        if (raw.empty())
            raw = blocks.read(*http, root);
        ensure(!raw.empty(), "missing block by root");
        auto [slot, parent] = block_link(chain.step.s, raw);
        ensure(slot > std::max(anchor, opts.resume_after) &&
                   (history.empty() ? slot == end : slot < child) && child - slot <= opts.max_gap &&
                   parent != root,
               "invalid finalized ancestry");
        if (envelope_window > 1 || column_window > 1 || !opts.fallback_sources.empty()) {
            auto fork = chain.step.s.at(chain.step.s.fork_at(slot / chain.step.s.slots_per_epoch));
            auto planning = fork.has(Fork::Gloas) || (fork.fork == Fork::Fulu && column_window > 1);
            // Authenticate every parent pointer before another source sees it.
            if (!decoded && (planning || !opts.fallback_sources.empty())) {
                decoded.emplace(decode<SignedBeaconBlock>(fork, raw));
                ensure(hash_tree_root(fork, decoded->message) == root, "fetched block root mismatch");
            }
            if (planning) {
                const auto &block = *decoded;
                if (fork.fork == Fork::Fulu) {
                    // Fulu carries the payload in the block. It has no
                    // envelope and no child can skip its commitments.
                    if (!block.message.body.blob_kzg_commitments.empty())
                        column_plan.push_back({slot, root});
                } else {
                    const auto &bid = block.message.body.signed_execution_payload_bid.message;
                    if (slot == end || selected == bid.block_hash)
                        plan(slot, root, bid);
                    selected = bid.parent_block_hash;
                }
            }
        }
        history.push(root, slot, raw);
        child = slot;
        root = parent;
    }
    hints.finish();
    ensure(!history.empty() && child - anchor <= opts.max_gap, "disconnected finalized ancestry");
    const auto &anchor_bid = chain.step.state.latest_execution_payload_bid;
    if (chain.needs_envelope() && selected == anchor_bid.block_hash)
        plan(anchor, chain.head, anchor_bid);
    Prefetch downloads;
    if (envelope_window > 1)
        downloads.envelopes =
            std::make_shared<OrderedDownloads>(std::move(envelope_plan), envelope_window, envelopes);
    chain.fetch = envelope_reader(http, envelopes, opts.watch || opts.retry_envelopes, end,
                                  downloads.envelopes);
    if (column_window > 1) {
        downloads.columns =
            std::make_shared<OrderedDownloads>(std::move(column_plan), column_window, columns);
        chain.fetch_columns = [queue = downloads.columns](u64 slot, const Root &root) {
            return queue->receive(slot, root);
        };
    }
    Buffer raw;
    while (!history.empty()) {
        auto [expected, slot] = history.pop(raw);
        chain.apply(raw, slot);
        ensure(chain.head == expected, "fetched block root mismatch");
    }
    if (tip)
        *tip = std::move(raw);
    return downloads;
}

struct FollowTarget {
    u64 slot;
    std::string block, state;
    std::optional<ProvenFinality> proof;
};
FollowTarget next_target(const Chain &chain, const Options &opts, Http &http, const std::string &url) {
    if (opts.read_finality) {
        // Only this read precedes all changes to the chain and archive.
        // Without quorum there is no target. Request a new proof on the
        // next poll, without ever replaying a partially applied range.
        auto retry = [&](const std::exception &e) {
            std::cerr << "retry_finality " << chain.step.state.slot << " after "
                      << opts.poll_seconds << "s: " << e.what() << '\n';
            std::this_thread::sleep_for(std::chrono::seconds(opts.poll_seconds));
        };
        for (;;) {
            try {
                auto cert = opts.read_finality(chain.step.s, chain.step.state, chain.root);
                const auto &header = cert.header;
                return {header.slot, hex(hash_tree_root(chain.step.s, header)), hex(header.state_root),
                        cert};
            } catch (const Http::Unavailable &e) {
                if (!opts.watch)
                    throw;
                retry(e);
            } catch (const InsufficientFinality &e) {
                if (!opts.watch)
                    throw;
                retry(e);
            }
        }
    }
    auto id = opts.finalized_slot ? std::to_string(*opts.finalized_slot) : "finalized";
    auto response = Json::parse(http.request(url + "/eth/v1/beacon/headers/" + id));
    ensure(response.at("finalized").get<bool>(), "source target is not finalized");
    ensure(!response.at("execution_optimistic").get<bool>(), "source target is optimistic");
    const auto &target = response.at("data");
    ensure(target.at("canonical").get<bool>(), "noncanonical target");
    const auto &message = target.at("header").at("message");
    auto slot = message.at("slot").get<std::string>();
    u64 end = 0;
    auto parsed = std::from_chars(slot.data(), slot.data() + slot.size(), end);
    ensure(parsed.ec == std::errc{} && parsed.ptr == slot.data() + slot.size(),
           "invalid finalized slot");
    ensure(!opts.finalized_slot || end == *opts.finalized_slot, "wrong finalized header slot");
    return {end, target.at("root").get<std::string>(), message.at("state_root").get<std::string>(), {}};
}
} // namespace
void follow(Chain &chain, const Options &opts, const PublishTip &publish, bool pending_tip) {
    ensure(!opts.finalized_slot ||
               (opts.by_root && !opts.watch && !opts.read_finality &&
                *opts.finalized_slot > std::max(chain.step.state.slot, opts.resume_after)),
           "expected a later --finalized-slot for one unsigned-header follow by root");
    ensure(!opts.read_finality || (opts.by_root && !opts.resume_after),
           "signed finality requires by-root replay from a post-block state");
    ensure(!publish || (opts.by_root && opts.archive_dir.empty()),
           "signed tip publication requires in-memory by-root follow");
    ensure(!pending_tip || publish, "pending tip requires a publisher");
    ensure(opts.poll_seconds && opts.poll_seconds <= 3600, "invalid follow poll interval");
    const auto bases = checked_follow_sources(opts);
    auto stats = bases.size() > 1 ? std::make_shared<FallbackStats>() : nullptr;
    auto http = std::make_shared<Http>();
    const auto &url = bases.front();
    const bool retry = opts.by_root && (opts.watch || opts.retry_root_reads);
    const RootEndpoint envelopes(bases, "/eth/v1/beacon/execution_payload_envelopes/", stats, retry);
    RootEndpoint columns(bases, "/eth/v1/debug/beacon/data_column_sidecars/", stats, retry);
    if (chain.check_columns) {
        check_column_indices(opts.column_indices);
        for (auto index : opts.column_indices) {
            columns.query += columns.query.empty() ? "?indices=" : ",";
            columns.query += std::to_string(index);
        }
    }
    auto direct = envelope_reader(http, envelopes, false, 0);
    auto direct_columns = [http, columns](u64, const Root &root) { return columns.read(*http, root); };
    chain.fetch = direct;
    if (chain.check_columns)
        chain.fetch_columns = direct_columns;
    ensure(!opts.ancestry_prefetch || (opts.by_root && *opts.ancestry_prefetch &&
                                       *opts.ancestry_prefetch <= Options::max_prefetch),
           "invalid ancestry prefetch window");
    ensure(!opts.envelope_prefetch || (opts.by_root && *opts.envelope_prefetch &&
                                       *opts.envelope_prefetch <= Options::max_envelope_prefetch),
           "invalid envelope prefetch window");
    ensure(!opts.column_prefetch || (opts.by_root && chain.check_columns && *opts.column_prefetch &&
                                     *opts.column_prefetch <= Options::max_column_prefetch),
           "invalid prefetch-columns window");
    const auto window = opts.prefetch.value_or(1);
    ensure(window && window <= Options::max_prefetch, "invalid prefetch window");
    const RootEndpoint blocks(bases, "/eth/v2/beacon/blocks/", stats, retry);
    std::vector<Download> pending(window == 1 ? 0 : window);
    std::optional<u64> saved;
    do {
        const auto target = next_target(chain, opts, *http, url);
        const auto end = target.slot;
        const auto &state = chain.step.state;
        if (end >= state.slot && (!opts.resume_after || end > opts.resume_after)) {
            u64 consumed = std::max(state.slot, opts.resume_after), requested = consumed;
            Prefetch downloads;
            // Only retry an unchanged tip that this follower previously
            // published without an envelope. A startup state is not evidence
            // of a signed block. Chain::finish still verifies any late bytes.
            if (publish && (end > state.slot || (pending_tip && chain.needs_envelope()))) {
                chain.collecting.emplace();
                chain.collecting->slot = end;
            }
            if (opts.by_root)
                downloads = follow_roots(chain, opts, http, blocks, end, target.block, envelopes, columns,
                                         chain.collecting ? &chain.collecting->block : nullptr);
            else if (opts.watch || opts.retry_envelopes)
                chain.fetch = envelope_reader(http, envelopes, true, end);
            while (!opts.by_root && consumed < end) {
                ensure(consumed - state.slot < opts.max_gap, "gap exceeds limit");
                // Workers only download SSZ. Never speculate past this target
                // or the maximum gap from the last verified block.
                while (!pending.empty() && requested < end && requested - consumed < window &&
                       requested - state.slot < opts.max_gap) {
                    ++requested;
                    auto &job = pending[requested % window];
                    auto uri = blocks.primary() + std::to_string(requested);
                    job.result = std::async(std::launch::async, [&client = job.client, uri] {
                        return client.request(uri, true);
                    });
                }
                ++consumed;
                auto raw = pending.empty()
                               ? http->request(blocks.primary() + std::to_string(consumed), true)
                               : pending[consumed % window].result.get();
                // A 404 may be a skipped slot. The next block must still
                // link to the last verified header. Apply strictly in order.
                if (raw.empty())
                    continue;
                auto link = block_link(chain.step.s, raw);
                ensure(link.slot == consumed, "unexpected slot from node");
                // Slot lookups can leak a sibling of the latest block even
                // after finalization. Discard only that off-branch candidate.
                // A later signed child and both target roots must still match.
                if (consumed < end && state.latest_block_header.slot && link.parent != chain.head &&
                    link.parent == state.latest_block_header.parent_root) {
                    std::cerr << "ignored sibling slot " << consumed << " after " << state.slot << "\n";
                    continue;
                }
                chain.apply(raw, consumed);
            }
            ensure(state.slot == end && target.block == hex(chain.head),
                   "finalized target mismatch");
            ensure(target.state == hex(chain.root), "finalized state root mismatch");
            chain.finish();
            if (downloads.envelopes)
                ensure(downloads.envelopes->done(), "unconsumed envelope plan");
            chain.fetch = direct;
            if (downloads.columns) {
                // A terminal 404 defers the bid. Discard its speculative columns
                // (or download error) without checking or publishing them.
                ensure(downloads.columns->done() ||
                           (chain.needs_envelope() && downloads.columns->pending_only(end, chain.head)),
                       "unconsumed column plan");
                chain.fetch_columns = direct_columns;
            }
            downloads = {};
            if (stats)
                stats->report();
            if (saved != end)
                chain.persist();
            if (chain.collecting) {
                auto &tip = *chain.collecting;
                pending_tip = chain.needs_envelope();
                if (!tip.block.empty() || !tip.envelope.empty())
                    publish(std::move(tip));
                chain.collecting.reset();
            }
            if (saved != end) {
                saved = end;
                if (target.proof)
                    std::cout << "verified_finality " << end << " " << target.block
                              << " signature_slot " << target.proof->signature_slot << " participants "
                              << target.proof->participants << '\n';
                std::cout << "source_finalized " << end << " " << hex(chain.head) << std::endl;
            }
        } else
            ensure(opts.watch, "source is behind the checkpoint");
        if (opts.watch)
            std::this_thread::sleep_for(std::chrono::seconds(opts.poll_seconds));
    } while (opts.watch);
}
} // namespace cl
