#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "miio/md5.h"

namespace miio {

/// RC4 keystream cipher (used by the Xiaomi cloud API, ENCRYPT-RC4 mode).
class Rc4 {
public:
    explicit Rc4(const std::uint8_t* key, std::size_t key_len) noexcept;
    explicit Rc4(const bytes& key) noexcept : Rc4(key.data(), key.size()) {}
    explicit Rc4(std::string_view key) noexcept
        : Rc4(reinterpret_cast<const std::uint8_t*>(key.data()), key.size()) {}

    /// XOR the buffer with keystream (in place).
    void crypt(std::uint8_t* data, std::size_t len) noexcept;

    /// Encrypt/decrypt into a new buffer.
    bytes crypt(const bytes& data) noexcept;

    /// Burn `n` bytes of keystream (the cloud API discards 1024 bytes).
    void drop(std::size_t n) noexcept;

private:
    std::uint8_t s_[256];
    int i_ = 0, j_ = 0;
};

}  // namespace miio
