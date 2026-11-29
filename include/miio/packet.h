#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>

#include "miio/crypto.h"
#include "miio/md5.h"
#include "miio/types.h"

namespace miio {

constexpr std::uint16_t kMagic = 0x2131;
constexpr std::size_t kHeaderSize = 32;
constexpr std::size_t kMaxPacketSize = 65535;

/// Parsed miio packet header (32 bytes on the wire, big-endian).
///
/// Layout (matching com.xiaomi.miio libmiio.so init_msg_head/parse_msg_head):
///   [0..2)   magic    = 0x2131
///   [2..4)   length   = 32 + len(payload)
///   [4..12)  device id (8 bytes, big-endian; low 4 bytes = classic miio did)
///   [12..16) stamp (seconds since device boot, big-endian)
///   [16..32) checksum = md5(header[0:16] || token || payload)
struct PacketHeader {
    std::uint16_t length = 0;    // total payload length incl. header
    std::uint64_t device_id = 0;
    std::uint32_t stamp = 0;
    Block16 checksum{};
};

/// Parse a header from a datagram. Returns nullopt on bad magic/length/size.
std::optional<PacketHeader> parse_header(const std::uint8_t* data, std::size_t len);

/// Build the 16-byte "head" (magic, length, did, stamp) of a packet.
bytes build_head(std::uint64_t device_id, std::uint32_t stamp, std::uint16_t payload_len);

/// Compute the checksum for header head + token + payload.
Block16 compute_checksum(const bytes& head, const Token& token, const bytes& payload);

}  // namespace miio
