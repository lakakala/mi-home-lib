#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace miio {

using bytes = std::vector<std::uint8_t>;

/// MD5 digest, RFC 1321.
using Md5Digest = std::array<std::uint8_t, 16>;

/// Streaming MD5 context (RFC 1321).
class Md5 {
public:
    Md5() noexcept;
    void update(const std::uint8_t* data, std::size_t len) noexcept;
    void update(std::string_view data) noexcept {
        update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    }
    Md5Digest finalize() noexcept;
    void reset() noexcept;

private:
    std::uint32_t state_[4];
    std::uint64_t bit_count_;
    std::uint8_t buffer_[64];
};

/// One-shot MD5 of a byte range.
Md5Digest md5(const std::uint8_t* data, std::size_t len) noexcept;
inline Md5Digest md5(const bytes& data) noexcept { return md5(data.data(), data.size()); }
inline Md5Digest md5(std::string_view data) noexcept {
    return md5(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

}  // namespace miio
