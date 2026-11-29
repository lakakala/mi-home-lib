#include "miio/http.h"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sstream>

namespace miio {
namespace {

struct ParsedUrl {
    std::string scheme, host, path;
    int port = 443;
    bool ok = false;
};

ParsedUrl parse_url(const std::string& url) {
    ParsedUrl p;
    std::string rest = url;
    const auto scheme_pos = rest.find("://");
    if (scheme_pos == std::string::npos) return p;
    p.scheme = rest.substr(0, scheme_pos);
    rest = rest.substr(scheme_pos + 3);
    const auto slash = rest.find('/');
    std::string authority = rest.substr(0, slash);
    p.path = slash == std::string::npos ? "/" : rest.substr(slash);
    const auto colon = authority.rfind(':');
    if (colon != std::string::npos) {
        p.host = authority.substr(0, colon);
        p.port = std::stoi(authority.substr(colon + 1));
    } else {
        p.host = authority;
    }
    p.ok = p.scheme == "https" || p.scheme == "http";
    if (p.scheme == "http" && colon == std::string::npos) p.port = 80;
    return p;
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim(const std::string& s) {
    auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

// ---- minimal blocking TLS socket ---------------------------------------
class TlsConn {
public:
    TlsConn(const ParsedUrl& url, int timeout_ms) {
        sock_ = connect_tcp(url.host, url.port, timeout_ms);
        if (url.scheme == "https") {
            ssl_ctx_ = SSL_CTX_new(TLS_client_method());
            if (!ssl_ctx_) throw NetworkError("SSL_CTX_new failed");
            SSL_CTX_set_default_verify_paths(ssl_ctx_);
            ssl_ = SSL_new(ssl_ctx_);
            SSL_set_fd(ssl_, sock_);
            SSL_set_tlsext_host_name(ssl_, url.host.c_str());
            if (SSL_connect(ssl_) != 1) {
                throw NetworkError(std::string("TLS handshake failed: ") +
                                   ERR_error_string(ERR_get_error(), nullptr));
            }
        } else {
            ssl_ = nullptr;
            ssl_ctx_ = nullptr;
        }
    }

    ~TlsConn() {
        if (ssl_) {
            SSL_shutdown(ssl_);
            SSL_free(ssl_);
        }
        if (ssl_ctx_) SSL_CTX_free(ssl_ctx_);
        if (sock_ >= 0) ::close(sock_);
    }

    void write_all(const std::string& data) {
        size_t off = 0;
        while (off < data.size()) {
            int n = ssl_ ? SSL_write(ssl_, data.data() + off, static_cast<int>(data.size() - off))
                         : static_cast<int>(::send(sock_, data.data() + off, data.size() - off, 0));
            if (n <= 0) {
                if (ssl_ && SSL_get_error(ssl_, n) == SSL_ERROR_WANT_READ) continue;
                throw NetworkError("write failed");
            }
            off += static_cast<size_t>(n);
        }
    }

    /// Read with timeout; returns 0 on EOF, throws NetworkError on error.
    std::string read_some(int timeout_ms) {
        if (wait_readable(timeout_ms) <= 0) throw NetworkError("read timeout");
        char buf[16384];
        int n = ssl_ ? SSL_read(ssl_, buf, sizeof(buf))
                     : static_cast<int>(::recv(sock_, buf, sizeof(buf), 0));
        if (n <= 0) return "";
        return std::string(buf, static_cast<size_t>(n));
    }

private:
    static int connect_tcp(const std::string& host, int port, int timeout_ms) {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
            throw NetworkError("DNS resolution failed: " + host);
        }
        int fd = -1;
        for (addrinfo* ai = res; ai; ai = ai->ai_next) {
            fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) continue;
            // non-blocking connect with timeout
            int flags = ::fcntl(fd, F_GETFL, 0);
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            int r = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
            if (r < 0 && errno == EINPROGRESS) {
                pollfd pfd{fd, POLLOUT, 0};
                r = ::poll(&pfd, 1, timeout_ms);
                if (r > 0) {
                    int err = 0;
                    socklen_t el = sizeof(err);
                    ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
                    r = (err == 0) ? 0 : -1;
                }
            }
            ::fcntl(fd, F_SETFL, flags);
            if (r == 0) break;
            ::close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0) throw NetworkError("connect failed: " + host);
        return fd;
    }

    int wait_readable(int timeout_ms) {
        pollfd pfd{sock_, POLLIN, 0};
        return ::poll(&pfd, 1, timeout_ms);
    }

    int sock_ = -1;
    SSL* ssl_ = nullptr;
    SSL_CTX* ssl_ctx_ = nullptr;
};

/// Read exactly one HTTP response (status line + headers + body).
HttpResponse read_response(TlsConn& conn, int timeout_ms) {
    std::string raw;
    // read until end of headers
    while (raw.find("\r\n\r\n") == std::string::npos && raw.size() < 1024 * 1024) {
        std::string chunk = conn.read_some(timeout_ms);
        if (chunk.empty()) break;
        raw += chunk;
    }
    auto head_end = raw.find("\r\n\r\n");
    if (head_end == std::string::npos) throw NetworkError("malformed HTTP response");

    HttpResponse resp;
    std::string head = raw.substr(0, head_end);
    std::string leftover = raw.substr(head_end + 4);

    std::istringstream hs(head);
    std::getline(hs, resp.status_line);
    resp.status_line = trim(resp.status_line);
    // "HTTP/1.1 200 OK"
    auto sp1 = resp.status_line.find(' ');
    resp.status = sp1 == std::string::npos ? 0 : std::stoi(resp.status_line.substr(sp1 + 1));

    std::string line;
    while (std::getline(hs, line)) {
        line = trim(line);
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = lower(trim(line.substr(0, colon)));
        std::string v = trim(line.substr(colon + 1));
        resp.headers[k] = v;
    }

    const auto& headers = resp.headers;
    if (headers.count("transfer-encoding") &&
        headers.at("transfer-encoding").find("chunked") != std::string::npos) {
        // dechunk
        std::string body = leftover;
        while (true) {
            auto crlf = body.find("\r\n");
            if (crlf == std::string::npos) {
                std::string more = conn.read_some(timeout_ms);
                if (more.empty()) break;
                body += more;
                continue;
            }
            std::string size_hex = body.substr(0, crlf);
            size_t size = std::strtoul(size_hex.c_str(), nullptr, 16);
            body = body.substr(crlf + 2);
            while (body.size() < size + 2) {
                std::string more = conn.read_some(timeout_ms);
                if (more.empty()) return resp;
                body += more;
            }
            resp.body.insert(resp.body.end(), body.begin(), body.begin() + size);
            body = body.substr(size + 2);
            if (size == 0) break;
        }
    } else if (headers.count("content-length")) {
        size_t want = std::strtoull(headers.at("content-length").c_str(), nullptr, 10);
        resp.body.insert(resp.body.end(), leftover.begin(), leftover.end());
        while (resp.body.size() < want) {
            std::string more = conn.read_some(timeout_ms);
            if (more.empty()) break;
            resp.body.insert(resp.body.end(), more.begin(), more.end());
        }
        resp.body.resize(want);
    } else {
        resp.body.insert(resp.body.end(), leftover.begin(), leftover.end());
        while (true) {
            std::string more = conn.read_some(timeout_ms);
            if (more.empty()) break;
            resp.body.insert(resp.body.end(), more.begin(), more.end());
        }
    }
    return resp;
}

}  // namespace

struct HttpClient::Impl {
    std::map<std::string, std::string> cookies;
};

HttpClient::HttpClient() : impl_(new Impl()) {}
HttpClient::~HttpClient() { delete impl_; }

HttpClient::HttpClient(HttpClient&& other) noexcept : impl_(other.impl_) { other.impl_ = nullptr; }

HttpClient& HttpClient::operator=(HttpClient&& other) noexcept {
    if (this != &other) {
        delete impl_;
        impl_ = other.impl_;
        other.impl_ = nullptr;
    }
    return *this;
}

std::string HttpClient::url_encode(const std::string& value) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : value) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0f]);
        }
    }
    return out;
}

std::string HttpClient::cookie(const std::string& name) const {
    auto it = impl_->cookies.find(name);
    return it == impl_->cookies.end() ? "" : it->second;
}

void HttpClient::set_cookie(const std::string& name, const std::string& value) {
    impl_->cookies[name] = value;
}

void HttpClient::clear_cookies() { impl_->cookies.clear(); }

HttpResponse HttpClient::request(const std::string& url, const std::string& method,
                                 const std::map<std::string, std::string>& form,
                                 const std::map<std::string, std::string>& headers,
                                 int timeout_ms) {
    std::string current = url;
    for (int hop = 0; hop < 5; ++hop) {
        ParsedUrl p = parse_url(current);
        if (!p.ok) throw NetworkError("bad URL: " + current);

        std::string body;
        for (const auto& [k, v] : form) {
            if (!body.empty()) body += "&";
            body += url_encode(k) + "=" + url_encode(v);
        }

        std::string req = method + " " + p.path + " HTTP/1.1\r\n";
        req += "Host: " + p.host + "\r\n";
        req += "User-Agent: miio-cpp/0.1\r\n";
        req += "Accept: */*\r\n";
        req += "Accept-Encoding: identity\r\n";
        req += "Connection: close\r\n";
        if (!body.empty()) {
            req += "Content-Type: application/x-www-form-urlencoded\r\n";
            req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        }
        for (const auto& [k, v] : headers) req += k + ": " + v + "\r\n";
        if (!impl_->cookies.empty()) {
            std::string c;
            for (const auto& [k, v] : impl_->cookies) {
                if (!c.empty()) c += "; ";
                c += k + "=" + v;
            }
            req += "Cookie: " + c + "\r\n";
        }
        req += "\r\n" + body;

        TlsConn conn(p, timeout_ms);
        conn.write_all(req);
        HttpResponse resp = read_response(conn, timeout_ms);

        // store cookies
        auto it = resp.headers.find("set-cookie");
        if (it != resp.headers.end()) {
            auto semi = it->second.find(';');
            std::string pair = it->second.substr(0, semi);
            auto eq = pair.find('=');
            if (eq != std::string::npos) {
                impl_->cookies[trim(pair.substr(0, eq))] = trim(pair.substr(eq + 1));
            }
        }

        if (resp.status >= 300 && resp.status < 400 && resp.headers.count("location")) {
            std::string loc = resp.headers.at("location");
            if (loc.rfind("http", 0) != 0) {  // relative
                loc = p.scheme + "://" + p.host + loc;
            }
            current = loc;
            continue;
        }
        return resp;
    }
    throw NetworkError("too many redirects");
}

}  // namespace miio
