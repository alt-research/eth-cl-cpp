// SPDX-License-Identifier: GPL-3.0-only
#include "cl/node.hpp"
#include "block_spool.hpp"
#include "cl/build_payload.hpp"
#include "cl/get_blobs.hpp"
#include "cl/beacon_http.hpp"
#include "cl/execution.hpp"
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <json.hpp>
#include <charconv>
#include <chrono>
#include <ctime>
#include <cstdio>
#include <future>
#include <iostream>
#include <memory>
#include <thread>

namespace cl {
namespace {
using Json = nlohmann::json;
struct Response {
    Buffer bytes;
    static size_t write(char *data, size_t size, size_t n, void *context) noexcept {
        auto &dst = static_cast<Response *>(context)->bytes;
        constexpr usize limit = 64 * 1024 * 1024;
        if (!size || n > (limit - dst.size()) / size)
            return 0;
        try {
            dst.insert(dst.end(), data, data + size * n);
            return size * n;
        } catch (...) {
            return 0;
        }
    }
};
class Http {
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle{curl_easy_init(), curl_easy_cleanup};

  public:
    Buffer request(const std::string &url, bool binary = false, const std::string &body = {},
                   const std::string &auth = {}, bool attestation = false, long timeout_ms = 45000) {
        ensure(url.starts_with("http://") || url.starts_with("https://"), "expected HTTP(S) endpoint");
        auto h = handle.get();
        ensure(h, "curl initialization failed");
        curl_easy_reset(h);
        Response result;
        curl_slist *raw = nullptr;
        auto add_header = [&](const char *str) {
            auto next = curl_slist_append(raw, str);
            if (!next) {
                curl_slist_free_all(raw);
                throw std::bad_alloc();
            }
            raw = next;
        };
        add_header(binary ? "Accept: application/octet-stream" : "Accept: application/json");
        if (!auth.empty())
            add_header(auth.c_str());
        if (attestation) {
            add_header("Content-Type: application/octet-stream");
            add_header("Eth-Consensus-Version: izar");
        } else if (!body.empty())
            add_header("Content-Type: application/json");
        std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(raw, curl_slist_free_all);
        auto set = [&](CURLoption opt, auto value) {
            ensure(curl_easy_setopt(h, opt, value) == CURLE_OK, "curl option failed");
        };
        set(CURLOPT_URL, url.c_str());
        set(CURLOPT_HTTPHEADER, headers.get());
        set(CURLOPT_WRITEFUNCTION, &Response::write);
        set(CURLOPT_WRITEDATA, &result);
        set(CURLOPT_CONNECTTIMEOUT, 10L);
        ensure(timeout_ms > 0, "request deadline expired");
        set(CURLOPT_TIMEOUT_MS, timeout_ms);
        set(CURLOPT_NOSIGNAL, 1L);
        if (!body.empty()) {
            set(CURLOPT_POSTFIELDS, body.c_str());
            set(CURLOPT_POSTFIELDSIZE, long(body.size()));
        }
        auto status = curl_easy_perform(h);
        if (status != CURLE_OK)
            throw std::runtime_error(curl_easy_strerror(status));
        long code = 0;
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
        if (code == 404 && binary)
            return {};
        if (code != 200)
            throw std::runtime_error("HTTP " + std::to_string(code));
        ensure(attestation || !result.bytes.empty(), "empty response");
        return std::move(result.bytes);
    }
};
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
        // Capabilities alone do not say when the EL activates a fork. The
        // pinned Orb genesis has bogotaTime=0, but its original eth-cpp only
        // understood the Amsterdam API. Explicit schedules are always strict.
        if (bogota_time)
            return timestamp >= *bogota_time;
        return s.deposit_chain_id == 708091751 && s.has(Fork::Izar) &&
               s.version(Fork::Izar) == Bytes<4>{0xa0, 0x88, 0x22, 0x95} &&
               s.start_of(Fork::Izar) == 0 && supports("engine_newPayloadV6");
    }
    bool supports(const std::string &method) const {
        return std::find(methods.begin(), methods.end(), method) != methods.end();
    }
    Json call(const std::string &method, Json params, long timeout_ms = 45000) {
        ++id;
        auto body =
            Json{{"id", id}, {"jsonrpc", "2.0"}, {"method", method}, {"params", std::move(params)}}
                .dump();
        auto reply =
            Json::parse(http.request(url, false, body, authorization(secret), false, timeout_ms));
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
        auto input = text(opts.secret);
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
void submit_izar_attestation(const std::string &url, View bytes, long timeout_ms) {
    ensure(!bytes.empty(), "empty attestation");
    Http client;
    client.request(url, false, std::string(bytes.begin(), bytes.end()), {}, true, timeout_ms);
}
Execution engine_client(const Options &opts, bool report, NotifyForkchoice *notify) {
    auto client = std::make_shared<Engine>(opts);
    if (report)
        for (const auto &method : client->methods)
            std::cout << method << "\n";
    if (notify)
        *notify = [client](const Spec &s, const ForkchoiceUpdate &choice) {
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
            const auto reply = client->call(method, std::move(params));
            const auto &status = reply.at("payloadStatus");
            ensure(reply.at("payloadId").is_null() && status.at("status") == "VALID",
                   "execution engine rejected fork choice");
            ensure(valid_hash(status, choice.head), "fork choice hash mismatch");
            if (version == 5)
                ensure(status.at("inclusionListSatisfied") == true,
                       "fork choice inclusion list not satisfied");
        };
    return [client](const Spec &s, const NewPayloadRequest &req) {
        int v = client->bogota(s, req.execution_payload.timestamp) ? 6
                : s.has(Fork::Gloas)                               ? 5
                : s.has(Fork::Electra)                             ? 4
                : s.has(Fork::Deneb)                               ? 3
                : s.has(Fork::Capella)                             ? 2
                                                                   : 1;
        ensure(v != 6 || s.has(Fork::Gloas), "Bogota requires an Amsterdam payload");
        auto method = "engine_newPayloadV" + std::to_string(v);
        ensure(std::find(client->methods.begin(), client->methods.end(), method) !=
                   client->methods.end(),
               "execution client did not advertise required payload version");
        auto params = request_params(s, req);
        // Historical imports have no locally collected proposer inclusion list.
        if (v == 6)
            params.push_back(Json::array());
        auto status = client->call(method, std::move(params));
        ensure(status.at("status") == "VALID", "execution engine did not return VALID");
        if (v == 6)
            ensure(status.at("inclusionListSatisfied") == true, "payload inclusion list not satisfied");
        ensure(valid_hash(status, req.execution_payload.block_hash), "engine hash mismatch");
    };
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
struct RootEndpoint {
    std::string path, query;
    std::string operator()(const Root &root) const { return path + hex(root) + query; }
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
        auto url = endpoint(jobs[index].root);
        worker.result = std::async(std::launch::async,
                                   [&client = worker.client, url] { return client.request(url, true); });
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
// Resolve the advertised root's ancestry before applying any blocks. Spool
// transient bytes to an anonymous file so a long range has bounded memory.
Prefetch follow_roots(Chain &chain, const Options &opts, Http &http, const std::string &blocks, u64 end,
                      const std::string &target, const RootEndpoint &envelopes,
                      const RootEndpoint &columns) {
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
    u64 child = end;
    while (root != chain.head) {
        ensure(history.size() < 65536 && child > anchor, "finalized ancestry does not reach checkpoint");
        auto raw = http.request(blocks + hex(root), true);
        ensure(!raw.empty(), "missing block by root");
        auto [slot, parent] = block_link(chain.step.s, raw);
        ensure(slot > std::max(anchor, opts.resume_after) &&
                   (history.empty() ? slot == end : slot < child) && child - slot <= opts.max_gap &&
                   parent != root,
               "invalid finalized ancestry");
        if (envelope_window > 1 || column_window > 1) {
            auto fork = chain.step.s.at(chain.step.s.fork_at(slot / chain.step.s.slots_per_epoch));
            if (fork.has(Fork::Gloas)) {
                auto block = decode<SignedBeaconBlock>(fork, raw);
                ensure(hash_tree_root(fork, block.message) == root, "fetched block root mismatch");
                const auto &bid = block.message.body.signed_execution_payload_bid.message;
                if (slot == end || selected == bid.block_hash)
                    plan(slot, root, bid);
                selected = bid.parent_block_hash;
            }
        }
        history.push(root, slot, raw);
        child = slot;
        root = parent;
    }
    ensure(!history.empty() && child - anchor <= opts.max_gap, "disconnected finalized ancestry");
    const auto &anchor_bid = chain.step.state.latest_execution_payload_bid;
    if (chain.needs_envelope() && selected == anchor_bid.block_hash)
        plan(anchor, chain.head, anchor_bid);
    Prefetch downloads;
    if (envelope_window > 1) {
        downloads.envelopes =
            std::make_shared<OrderedDownloads>(std::move(envelope_plan), envelope_window, envelopes);
        chain.fetch = [queue = downloads.envelopes](u64 slot, const Root &root) {
            return queue->receive(slot, root);
        };
    }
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
    return downloads;
}
} // namespace
void follow(Chain &chain, const Options &opts) {
    auto http = std::make_shared<Http>();
    std::string url = opts.source;
    while (!url.empty() && url.back() == '/')
        url.pop_back();
    const RootEndpoint envelopes{url + "/eth/v1/beacon/execution_payload_envelopes/", {}};
    RootEndpoint columns{url + "/eth/v1/debug/beacon/data_column_sidecars/", "?indices=0"};
    if (chain.check_columns)
        for (usize i = 1; i < follow_column_count; ++i)
            columns.query += "," + std::to_string(i);
    auto direct = [http, envelopes](u64, const Root &root) {
        return http->request(envelopes(root), true);
    };
    auto direct_columns = [http, columns](u64, const Root &root) {
        return http->request(columns(root), true);
    };
    chain.fetch = direct;
    if (chain.check_columns)
        chain.fetch_columns = direct_columns;
    ensure(!opts.envelope_prefetch || (opts.by_root && *opts.envelope_prefetch &&
                                       *opts.envelope_prefetch <= Options::max_envelope_prefetch),
           "invalid envelope prefetch window");
    ensure(!opts.column_prefetch || (opts.by_root && chain.check_columns && *opts.column_prefetch &&
                                     *opts.column_prefetch <= Options::max_column_prefetch),
           "invalid prefetch-columns window");
    const auto window = opts.prefetch.value_or(1);
    ensure(window && window <= Options::max_prefetch, "invalid prefetch window");
    const auto blocks = url + "/eth/v2/beacon/blocks/";
    std::vector<Download> pending(window == 1 ? 0 : window);
    std::optional<u64> saved;
    do {
        const auto response = Json::parse(http->request(url + "/eth/v1/beacon/headers/finalized"));
        ensure(response.at("finalized").get<bool>(), "source target is not finalized");
        ensure(!response.at("execution_optimistic").get<bool>(), "source target is optimistic");
        const auto &target = response.at("data");
        ensure(target.at("canonical").get<bool>(), "noncanonical target");
        auto slot = target.at("header").at("message").at("slot").get<std::string>();
        u64 end = 0;
        auto parsed = std::from_chars(slot.data(), slot.data() + slot.size(), end);
        ensure(parsed.ec == std::errc{} && parsed.ptr == slot.data() + slot.size(),
               "invalid finalized slot");
        const auto &state = chain.step.state;
        if (end >= state.slot && (!opts.resume_after || end > opts.resume_after)) {
            u64 consumed = std::max(state.slot, opts.resume_after), requested = consumed;
            Prefetch downloads;
            if (opts.by_root)
                downloads = follow_roots(chain, opts, *http, blocks, end,
                                         target.at("root").get<std::string>(), envelopes, columns);
            while (!opts.by_root && consumed < end) {
                ensure(consumed - state.slot < opts.max_gap, "gap exceeds limit");
                // Workers only download SSZ. Never speculate past this target
                // or the maximum gap from the last verified block.
                while (!pending.empty() && requested < end && requested - consumed < window &&
                       requested - state.slot < opts.max_gap) {
                    ++requested;
                    auto &job = pending[requested % window];
                    auto uri = blocks + std::to_string(requested);
                    job.result = std::async(std::launch::async, [&client = job.client, uri] {
                        return client.request(uri, true);
                    });
                }
                ++consumed;
                auto raw = pending.empty() ? http->request(blocks + std::to_string(consumed), true)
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
            ensure(state.slot == end && target.at("root").get<std::string>() == hex(chain.head),
                   "finalized target mismatch");
            ensure(target.at("header").at("message").at("state_root").get<std::string>() ==
                       hex(chain.root),
                   "finalized state root mismatch");
            chain.finish();
            if (downloads.envelopes) {
                ensure(downloads.envelopes->done(), "unconsumed envelope plan");
                chain.fetch = direct;
            }
            if (downloads.columns) {
                // A terminal 404 defers the bid. Discard its speculative columns
                // (or download error) without checking or publishing them.
                ensure(downloads.columns->done() ||
                           (chain.needs_envelope() && downloads.columns->pending_only(end, chain.head)),
                       "unconsumed column plan");
                chain.fetch_columns = direct_columns;
            }
            downloads = {};
            if (saved != end) {
                chain.persist();
                saved = end;
                std::cout << "source_finalized " << end << " " << hex(chain.head) << std::endl;
            }
        } else
            ensure(opts.watch, "source is behind the checkpoint");
        if (opts.watch)
            std::this_thread::sleep_for(std::chrono::seconds(12));
    } while (opts.watch);
}
} // namespace cl
