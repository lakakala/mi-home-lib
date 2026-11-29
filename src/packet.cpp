#include "miio/packet.h"

namespace miio {

namespace {

inline std::uint16_t read_be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}

inline void write_be16(std::uint8_t* p, std::uint16_t v) {
    p[0] = static_cast<std::uint8_t>(v >> 8);
    p[1] = static_cast<std::uint8_t>(v);
}

inline std::uint64_t read_be64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

inline void write_be64(std::uint8_t* p, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<std::uint8_t>(v);
        v >>= 8;
    }
}

inline std::uint32_t read_be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

inline void write_be32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v >> 24);
    p[1] = static_cast<std::uint8_t>(v >> 16);
    p[2] = static_cast<std::uint8_t>(v >> 8);
    p[3] = static_cast<std::uint8_t>(v);
}

}  // namespace

std::optional<PacketHeader> parse_header(const std::uint8_t* data, std::size_t len) {
    if (len < kHeaderSize) return std::nullopt;
    if (read_be16(data) != kMagic) return std::nullopt;

    PacketHeader h;
    h.length = read_be16(data + 2);
    if (h.length < kHeaderSize || h.length > len) return std::nullopt;
    h.device_id = read_be64(data + 4);
    h.stamp = read_be32(data + 12);
    std::copy(data + 16, data + 32, h.checksum.begin());
    return h;
}

bytes build_head(std::uint64_t device_id, std::uint32_t stamp, std::uint16_t payload_len) {
    bytes head(16);
    write_be16(head.data(), kMagic);
    write_be16(head.data() + 2, static_cast<std::uint16_t>(kHeaderSize + payload_len));
    write_be64(head.data() + 4, device_id);
    write_be32(head.data() + 12, stamp);
    return head;
}

Block16 compute_checksum(const bytes& head, const Token& token, const bytes& payload) {
    bytes input;
    input.reserve(head.size() + token.size() + payload.size());
    input.insert(input.end(), head.begin(), head.end());
    input.insert(input.end(), token.begin(), token.end());
    input.insert(input.end(), payload.begin(), payload.end());
    Block16 out{};
    auto d = md5(input);
    std::copy(d.begin(), d.end(), out.begin());
    return out;
}

}  // namespace miio
