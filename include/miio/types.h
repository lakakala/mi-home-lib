#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#include "miio/md5.h"

namespace miio {

/// 16-byte device token.
using Token = std::array<std::uint8_t, 16>;

/// Parse a 32-char hex string (a device token) into bytes.
/// @throws std::invalid_argument on malformed input.
Token parse_token(std::string_view hex);

/// Parse a hex string into arbitrary bytes.
/// @throws std::invalid_argument on malformed input.
bytes parse_hex(std::string_view hex);

/// Render bytes as lowercase hex.
std::string to_hex(const std::uint8_t* data, std::size_t len);
inline std::string to_hex(const bytes& data) { return to_hex(data.data(), data.size()); }
inline std::string to_hex(const Token& t) { return to_hex(t.data(), t.size()); }

template <std::size_t N>
std::string to_hex(const std::array<std::uint8_t, N>& data) {
    return to_hex(data.data(), data.size());
}

/// Render a device id as a decimal string (as used in the app / cloud API).
inline std::string to_did_string(std::uint64_t did) { return std::to_string(did); }

/// Parse a decimal device id.
std::uint64_t parse_did(std::string_view decimal);

}  // namespace miio
