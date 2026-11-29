#include "miio/base64.h"

#include <stdexcept>

namespace miio {
namespace {

constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int decode_char(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

}  // namespace

std::string base64_encode(const std::uint8_t* data, std::size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (std::size_t i = 0; i < len; i += 3) {
        std::uint32_t v = static_cast<std::uint32_t>(data[i]) << 16;
        bool has1 = i + 1 < len, has2 = i + 2 < len;
        if (has1) v |= static_cast<std::uint32_t>(data[i + 1]) << 8;
        if (has2) v |= data[i + 2];
        out.push_back(kTable[(v >> 18) & 0x3f]);
        out.push_back(kTable[(v >> 12) & 0x3f]);
        out.push_back(has1 ? kTable[(v >> 6) & 0x3f] : '=');
        out.push_back(has2 ? kTable[v & 0x3f] : '=');
    }
    return out;
}

bytes base64_decode(std::string_view input) {
    bytes out;
    out.reserve(input.size() / 4 * 3);
    std::uint32_t acc = 0;
    int acc_bits = 0;
    for (char c : input) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ') continue;
        int v = decode_char(c);
        if (v < 0) throw std::invalid_argument("invalid base64 character");
        acc = (acc << 6) | static_cast<std::uint32_t>(v);
        acc_bits += 6;
        if (acc_bits >= 8) {
            acc_bits -= 8;
            out.push_back(static_cast<std::uint8_t>(acc >> acc_bits));
        }
    }
    return out;
}

}  // namespace miio
