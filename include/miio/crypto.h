#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>

#include "miio/md5.h"
#include "miio/types.h"

namespace miio {

using Block16 = std::array<std::uint8_t, 16>;

/// AES-128-CBC encrypt in place. `buf.size()` must be a multiple of 16.
void aes128_cbc_encrypt(const Block16& key, const Block16& iv, bytes& buf);

/// AES-128-CBC decrypt in place. `buf.size()` must be a multiple of 16.
void aes128_cbc_decrypt(const Block16& key, const Block16& iv, bytes& buf);

/// PKCS#7 pad `data` to a multiple of `block_size` (16). Appends a full block
/// when already aligned. Returns the padded copy.
bytes pkcs7_pad(const bytes& data, std::size_t block_size = 16);

/// PKCS#7 unpad. Throws ProtocolError-ish logic upstream; returns unpadded copy.
/// @throws std::invalid_argument on invalid padding.
bytes pkcs7_unpad(const bytes& data, std::size_t block_size = 16);

/// miio session cipher: key = md5(token), iv = md5(key || token).
struct CipherKey {
    Block16 key;
    Block16 iv;
};

inline CipherKey cipher_key(const Token& token) {
    Block16 key{};
    auto k = md5(token.data(), token.size());
    std::copy(k.begin(), k.end(), key.begin());

    bytes iv_input(k.begin(), k.end());
    iv_input.insert(iv_input.end(), token.begin(), token.end());
    Block16 iv{};
    auto i = md5(iv_input);
    std::copy(i.begin(), i.end(), iv.begin());
    return {key, iv};
}

}  // namespace miio
