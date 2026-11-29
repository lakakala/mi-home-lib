#pragma once

#include <map>
#include <optional>
#include <string>

#include "miio/json.h"
#include "miio/md5.h"

namespace miio {
struct Credentials;

namespace detail {

/// Signing primitives for the api.io.mi.com ENCRYPT-RC4 scheme, extracted
/// from the app (wrf.java OooOO0o / ys2) and cross-checked with micloud.

/// base64(8 random bytes || minutes-since-epoch as 4-byte BE).
std::string gen_nonce();

/// base64(SHA256(b64dec(ssecurity) || b64dec(nonce))).
std::string signed_nonce(const std::string& ssecurity, const std::string& nonce);

/// base64(SHA1(UPPER(method) & path & k=v... & signed_nonce)) — the
/// "rc4_hash__" value (and the final "signature").
std::string enc_signature(const std::string& url, const std::string& method,
                          const std::string& signed_nonce_b64,
                          const std::map<std::string, std::string>& params);

/// base64(RC4[signed_nonce, drop 1024](utf8(value))).
std::string rc4_encrypt_param(const std::string& signed_nonce_b64, const std::string& value);

/// RC4[signed_nonce, drop 1024](data).
bytes rc4_decrypt(const std::string& signed_nonce_b64, const bytes& data);

/// Parse the QR long-poll success response JSON
/// ({userId, passToken, cUserId, ssecurity, location, ...}).
/// Returns nullopt when the response is an error (code != 0).
/// service_token is left empty (filled by the sts exchange).
std::optional<Credentials> parse_qr_login_result(const json& response);

}  // namespace detail
}  // namespace miio
