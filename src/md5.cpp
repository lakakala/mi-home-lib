#include "miio/md5.h"

#include <cstring>

namespace miio {
namespace {

inline std::uint32_t rotl(std::uint32_t x, int n) noexcept {
    return (x << n) | (x >> (32 - n));
}

inline std::uint32_t load_le32(const std::uint8_t* p) noexcept {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) |
           (std::uint32_t(p[3]) << 24);
}

inline void store_le32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
    p[2] = static_cast<std::uint8_t>(v >> 16);
    p[3] = static_cast<std::uint8_t>(v >> 24);
}

constexpr std::uint32_t kK[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
    0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
    0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
    0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
    0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
    0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
    0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
    0xeb86d391,
};

constexpr int kShift[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
};

inline std::uint32_t F(std::uint32_t x, std::uint32_t y, std::uint32_t z) noexcept {
    return (x & y) | (~x & z);
}
inline std::uint32_t G(std::uint32_t x, std::uint32_t y, std::uint32_t z) noexcept {
    return (x & z) | (y & ~z);
}
inline std::uint32_t H(std::uint32_t x, std::uint32_t y, std::uint32_t z) noexcept {
    return x ^ y ^ z;
}
inline std::uint32_t I(std::uint32_t x, std::uint32_t y, std::uint32_t z) noexcept {
    return y ^ (x | ~z);
}

void transform(std::uint32_t state[4], const std::uint8_t block[64]) noexcept {
    std::uint32_t m[16];
    for (int i = 0; i < 16; ++i) m[i] = load_le32(block + 4 * i);

    std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    for (int i = 0; i < 64; ++i) {
        std::uint32_t f;
        int g;
        if (i < 16) {
            f = F(b, c, d);
            g = i;
        } else if (i < 32) {
            f = G(b, c, d);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = H(b, c, d);
            g = (3 * i + 5) % 16;
        } else {
            f = I(b, c, d);
            g = (7 * i) % 16;
        }
        std::uint32_t tmp = d;
        d = c;
        c = b;
        b = b + rotl(a + f + kK[i] + m[g], kShift[i]);
        a = tmp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

}  // namespace

Md5::Md5() noexcept { reset(); }

void Md5::reset() noexcept {
    state_[0] = 0x67452301;
    state_[1] = 0xefcdab89;
    state_[2] = 0x98badcfe;
    state_[3] = 0x10325476;
    bit_count_ = 0;
}

void Md5::update(const std::uint8_t* data, std::size_t len) noexcept {
    std::size_t buffered = static_cast<std::size_t>(bit_count_ / 8) % 64;
    bit_count_ += static_cast<std::uint64_t>(len) * 8;

    if (buffered > 0) {
        std::size_t take = 64 - buffered;
        if (take > len) take = len;
        std::memcpy(buffer_ + buffered, data, take);
        buffered += take;
        data += take;
        len -= take;
        if (buffered == 64) {
            transform(state_, buffer_);
            buffered = 0;
        }
    }
    while (len >= 64) {
        transform(state_, data);
        data += 64;
        len -= 64;
    }
    if (len > 0) {
        std::memcpy(buffer_, data, len);
    }
}

Md5Digest Md5::finalize() noexcept {
    std::size_t buffered = static_cast<std::size_t>(bit_count_ / 8) % 64;
    std::uint8_t pad[72] = {0x80};
    std::size_t pad_len = (buffered < 56) ? (56 - buffered) : (120 - buffered);

    // bit count in bits, little-endian 64-bit
    std::uint8_t len_bytes[8];
    std::uint64_t total = bit_count_;
    for (int i = 0; i < 8; ++i) len_bytes[i] = static_cast<std::uint8_t>(total >> (8 * i));

    update(pad, pad_len);
    update(len_bytes, 8);

    Md5Digest out{};
    for (int i = 0; i < 4; ++i) store_le32(out.data() + 4 * i, state_[i]);
    return out;
}

Md5Digest md5(const std::uint8_t* data, std::size_t len) noexcept {
    Md5 ctx;
    ctx.update(data, len);
    return ctx.finalize();
}

}  // namespace miio
