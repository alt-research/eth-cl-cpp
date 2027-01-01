// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/spec.hpp"
#include <curl/curl.h>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#ifdef CL_LIGHT_LAZY_CURL
#include "light_curl.hpp"
#endif

namespace cl {
// One reusable curl handle per worker. Callers that need response metadata
// can enforce media type and fork version before parsing the body.
#ifdef CL_LIGHT_LAZY_CURL
class Http : private LightCurl {
#else
class Http {
#endif
    struct Response {
        Buffer bytes;
        usize limit;
        static size_t write(char *data, size_t size, size_t n, void *context) noexcept {
            auto &response = *static_cast<Response *>(context);
            auto &dst = response.bytes;
            if (!size || n > (response.limit - dst.size()) / size)
                return 0;
            try {
                dst.insert(dst.end(), data, data + size * n);
                return size * n;
            } catch (...) {
                return 0;
            }
        }
    };
    std::unique_ptr<CURL, decltype(&::curl_easy_cleanup)> handle{curl_easy_init(), curl_easy_cleanup};

  public:
    // Only an unavailable binary GET can be tried on another Beacon endpoint.
    // Protocol, TLS, partial response and body validation failures stay fatal.
    struct Unavailable : std::runtime_error {
        using std::runtime_error::runtime_error;
    };
    struct RootServerError : Unavailable {
        using Unavailable::Unavailable;
    };
    struct Headers {
        std::optional<std::string> content_type, consensus_version;
        static size_t receive(char *data, size_t size, size_t n, void *context) noexcept {
            auto &out = *static_cast<Headers *>(context);
            if (size != 1)
                return 0;
            try {
                std::string_view line(data, n);
                // Ignore metadata on earlier 1xx responses or CONNECT tunnels.
                if (line.starts_with("HTTP/")) {
                    out = {};
                    return n;
                }
                auto split = line.find(':');
                if (split == line.npos)
                    return n;
                std::string name(line.substr(0, split));
                for (char &c : name)
                    if (c >= 'A' && c <= 'Z')
                        c += 'a' - 'A';
                if (name != "content-type" && name != "eth-consensus-version")
                    return n;
                auto &field = name == "content-type" ? out.content_type : out.consensus_version;
                line.remove_prefix(split + 1);
                const auto start = line.find_first_not_of(" \t\r\n");
                if (field || start == line.npos)
                    return 0;
                field = line.substr(start, line.find_last_not_of(" \t\r\n") + 1 - start);
                return n;
            } catch (...) {
                return 0;
            }
        }
    };
    Buffer request(const std::string &url, bool binary = false, const std::string &body = {},
                   const std::string &auth = {}, bool attestation = false, long timeout_ms = 45000,
                   Headers *capture = nullptr, usize limit = 64u << 20, bool retry_root = false) {
        ensure(url.starts_with("http://") || url.starts_with("https://"), "expected HTTP(S) endpoint");
        auto h = handle.get();
        ensure(h, "curl initialization failed");
        curl_easy_reset(h);
        Response result{{}, limit};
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
        std::unique_ptr<curl_slist, decltype(&::curl_slist_free_all)> headers(raw, curl_slist_free_all);
        auto set = [&](CURLoption opt, auto value) {
            ensure(curl_easy_setopt(h, opt, value) == CURLE_OK, "curl option failed");
        };
        set(CURLOPT_URL, url.c_str());
        set(CURLOPT_HTTPHEADER, headers.get());
        set(CURLOPT_WRITEFUNCTION, &Response::write);
        set(CURLOPT_WRITEDATA, &result);
        if (capture) {
            *capture = {};
            set(CURLOPT_HEADERFUNCTION, &Headers::receive);
            set(CURLOPT_HEADERDATA, capture);
        }
        set(CURLOPT_CONNECTTIMEOUT, 10L);
        ensure(timeout_ms > 0, "request deadline expired");
        set(CURLOPT_TIMEOUT_MS, timeout_ms);
        set(CURLOPT_NOSIGNAL, 1L);
        if (!body.empty()) {
            set(CURLOPT_POSTFIELDS, body.c_str());
            set(CURLOPT_POSTFIELDSIZE, long(body.size()));
        }
        auto status = curl_easy_perform(h);
        long code = 0;
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
        // Capturing consensus headers for a proof does not change whether
        // this is a read-only request. Keep its 404 fatal below.
        const bool binary_get = binary && !attestation && body.empty() && auth.empty();
        if (status != CURLE_OK) {
            if (binary_get && code == 0 && result.bytes.empty() &&
                (status == CURLE_COULDNT_CONNECT || status == CURLE_COULDNT_RESOLVE_HOST ||
                 status == CURLE_OPERATION_TIMEDOUT))
                throw Unavailable(curl_easy_strerror(status));
            throw std::runtime_error(curl_easy_strerror(status));
        }
        if (code == 404 && binary && !capture)
            return {};
        if (retry_root && binary_get && !capture &&
            (code == 500 || code == 502 || code == 503 || code == 504))
            throw RootServerError("HTTP " + std::to_string(code));
        if (binary_get && (code == 408 || code == 429 || code == 502 || code == 503 || code == 504))
            throw Unavailable("HTTP " + std::to_string(code));
        if (code != 200)
            throw std::runtime_error("HTTP " + std::to_string(code));
        ensure(attestation || !result.bytes.empty(), "empty response");
        return std::move(result.bytes);
    }
};
} // namespace cl
