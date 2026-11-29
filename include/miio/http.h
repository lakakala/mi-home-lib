#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "miio/errors.h"
#include "miio/md5.h"

namespace miio {

/// A decoded HTTP response.
struct HttpResponse {
    int status = 0;
    std::map<std::string, std::string> headers;  // lowercased names
    std::vector<std::string> set_cookies;        // all Set-Cookie header values
    bytes body;
    std::string status_line;
};

/// Minimal HTTPS client (OpenSSL-backed) with a cookie jar, redirects and
/// form-encoded POST support. Response bodies may be chunked.
class HttpClient {
public:
    HttpClient();
    ~HttpClient();
    HttpClient(const HttpClient&) = delete;
    HttpClient& operator=(const HttpClient&) = delete;
    HttpClient(HttpClient&& other) noexcept;
    HttpClient& operator=(HttpClient&& other) noexcept;

    /// Perform a request. `form` fields are sent as
    /// application/x-www-form-urlencoded body on POST (and ignored on GET).
    /// Redirects (30x) are followed up to 5 hops; cookies are stored.
    /// @throws NetworkError on connection/TLS failures
    /// @throws CancelledError if `cancel` becomes true while waiting
    HttpResponse request(const std::string& url, const std::string& method,
                         const std::map<std::string, std::string>& form = {},
                         const std::map<std::string, std::string>& headers = {},
                         int timeout_ms = 15000,
                         const std::atomic<bool>* cancel = nullptr);

    std::string cookie(const std::string& name) const;
    void set_cookie(const std::string& name, const std::string& value);
    void clear_cookies();

    static std::string url_encode(const std::string& value);

private:
    struct Impl;
    Impl* impl_;
};

}  // namespace miio
