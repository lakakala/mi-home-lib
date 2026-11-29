#pragma once

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

#include "miio/md5.h"

namespace miio {

/// RFC 4648 base64 encode.
std::string base64_encode(const std::uint8_t* data, std::size_t len);
inline std::string base64_encode(const bytes& data) {
    return base64_encode(data.data(), data.size());
}
inline std::string base64_encode(std::string_view data) {
    return base64_encode(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

template <std::size_t N>
std::string base64_encode(const std::array<std::uint8_t, N>& data) {
    return base64_encode(data.data(), data.size());
}

/// RFC 4648 base64 decode.
/// @throws std::invalid_argument on malformed input.
bytes base64_decode(std::string_view input);

}  // namespace miio
