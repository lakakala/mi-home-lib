#pragma once

#include <array>
#include <cstdint>
#include <string_view>

#include "miio/md5.h"

namespace miio {

/// SHA-1 digest (RFC 3174), used by the cloud API rc4_hash__ signature.
using Sha1Digest = std::array<std::uint8_t, 20>;
Sha1Digest sha1(const std::uint8_t* data, std::size_t len) noexcept;
inline Sha1Digest sha1(const bytes& data) noexcept { return sha1(data.data(), data.size()); }
inline Sha1Digest sha1(std::string_view data) noexcept {
    return sha1(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

/// SHA-256 digest (FIPS 180-4), used for the cloud API signed nonce.
using Sha256Digest = std::array<std::uint8_t, 32>;
Sha256Digest sha256(const std::uint8_t* data, std::size_t len) noexcept;
inline Sha256Digest sha256(const bytes& data) noexcept {
    return sha256(data.data(), data.size());
}
inline Sha256Digest sha256(std::string_view data) noexcept {
    return sha256(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

}  // namespace miio
