// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <curl/curl.h>
#include <dlfcn.h>
#include <stdexcept>
#include <string>

namespace cl {
// Only the compact Linux light client uses this binding. Resolve every
// function before creating a handle. Keep libcurl resident until exit so
// all worker handles and their deleters can safely outlive static objects.
class LightCurl {
    static void *library() {
        static void *module = [] {
            auto *handle = dlopen("libcurl.so.4", RTLD_NOW | RTLD_LOCAL);
            if (!handle)
                throw std::runtime_error("HTTP transport requires libcurl.so.4");
            return handle;
        }();
        return module;
    }
    template <typename T> static T symbol(const char *name) {
        auto *address = dlsym(library(), name);
        if (!address)
            throw std::runtime_error(std::string("missing libcurl function ") + name);
        return reinterpret_cast<T>(address);
    }

  protected:
#define CL_CURL_FUNCTION(name) decltype(&::name) name = symbol<decltype(&::name)>(#name)
    CL_CURL_FUNCTION(curl_easy_init);
    CL_CURL_FUNCTION(curl_easy_cleanup);
    CL_CURL_FUNCTION(curl_easy_reset);
    CL_CURL_FUNCTION(curl_easy_setopt);
    CL_CURL_FUNCTION(curl_easy_getinfo);
    CL_CURL_FUNCTION(curl_easy_perform);
    CL_CURL_FUNCTION(curl_easy_strerror);
    CL_CURL_FUNCTION(curl_slist_append);
    CL_CURL_FUNCTION(curl_slist_free_all);
#undef CL_CURL_FUNCTION
};
} // namespace cl
