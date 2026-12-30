// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "http.hpp"

namespace cl::light_http {
using std::string;
using std::string_view;
inline string_view trim(string_view text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
        text.remove_suffix(1);
    return text;
}
inline void check_type(const Http::Headers &headers, bool binary) {
    ensure(headers.content_type.has_value(), "missing response content type");
    string type = *headers.content_type;
    for (auto &c : type)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    auto remaining = string_view(type);
    auto next = [&]() {
        auto end = remaining.find(';');
        auto result = trim(remaining.substr(0, end));
        remaining = end == remaining.npos ? string_view{} : remaining.substr(end + 1);
        return result;
    };
    ensure(next() == (binary ? "application/octet-stream" : "application/json"),
           "wrong light client content type");
    while (!remaining.empty()) {
        const auto parameter = next();
        const auto equals = parameter.find('=');
        if (trim(parameter.substr(0, equals)) == "charset") {
            ensure(equals != parameter.npos, "invalid charset parameter");
            auto charset = trim(parameter.substr(equals + 1));
            ensure(!binary && (charset == "utf-8" || charset == "\"utf-8\""),
                   "expected UTF-8 light client JSON");
        }
    }
}
} // namespace cl::light_http
