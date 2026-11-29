#include "miio/cloud_sign.h"

#include <cctype>
#include <ctime>
#include <random>

#include "miio/base64.h"
#include "miio/cloud.h"
#include "miio/hashes.h"
#include "miio/rc4.h"

namespace miio {
namespace detail {
namespace {

constexpr int kRc4Burn = 1024;  // the app's g7c discards 1024 keystream bytes

/// Extract the path part of a URL and strip the "/app" prefix, matching the
/// app's ys2.OooO0O0 / micloud's gen_enc_signature.
std::string sign_path(const std::string& url) {
    std::string path = url;
    auto slashslash = path.find("//");
    if (slashslash != std::string::npos) {
        path = path.substr(slashslash + 2);
        auto slash = path.find('/');
        path = slash == std::string::npos ? "/" : path.substr(slash);
    }
    if (path.rfind("/app/", 0) == 0) path = path.substr(4);
    if (path == "/app") path = "/";
    return path;
}

}  // namespace

std::string gen_nonce() {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    bytes nonce(8);
    std::uint64_t r = rng();
    for (int i = 0; i < 8; ++i) nonce[i] = static_cast<std::uint8_t>(r >> (8 * i));
    std::uint32_t minutes = static_cast<std::uint32_t>(std::time(nullptr) / 60);
    nonce.push_back(static_cast<std::uint8_t>(minutes >> 24));
    nonce.push_back(static_cast<std::uint8_t>(minutes >> 16));
    nonce.push_back(static_cast<std::uint8_t>(minutes >> 8));
    nonce.push_back(static_cast<std::uint8_t>(minutes));
    return base64_encode(nonce);
}

std::string signed_nonce(const std::string& ssecurity, const std::string& nonce) {
    bytes data = base64_decode(ssecurity);
    bytes n = base64_decode(nonce);
    data.insert(data.end(), n.begin(), n.end());
    return base64_encode(sha256(data));
}

std::string enc_signature(const std::string& url, const std::string& method,
                          const std::string& signed_nonce_b64,
                          const std::map<std::string, std::string>& params) {
    std::string method_upper = method;
    for (auto& c : method_upper)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

    std::string sign = method_upper + "&" + sign_path(url);
    for (const auto& [k, v] : params) sign += "&" + k + "=" + v;
    sign += "&" + signed_nonce_b64;
    return base64_encode(sha1(sign));
}

std::string rc4_encrypt_param(const std::string& signed_nonce_b64, const std::string& value) {
    Rc4 rc4(base64_decode(signed_nonce_b64));
    rc4.drop(kRc4Burn);
    bytes data(value.begin(), value.end());
    rc4.crypt(data.data(), data.size());
    return base64_encode(data);
}

bytes rc4_decrypt(const std::string& signed_nonce_b64, const bytes& data) {
    Rc4 rc4(base64_decode(signed_nonce_b64));
    rc4.drop(kRc4Burn);
    return rc4.crypt(data);
}

std::optional<Credentials> parse_qr_login_result(const json& response) {
    if (!response.contains("code") || response["code"] != 0) return std::nullopt;

    Credentials creds;
    creds.user_id = response.value("userId", "");
    creds.ssecurity = response.value("ssecurity", "");
    creds.cuser_id = response.value("cUserId", "");
    creds.pass_token = response.value("passToken", "");
    if (creds.user_id.empty() || creds.ssecurity.empty()) return std::nullopt;
    return creds;
}

}  // namespace detail
}  // namespace miio
