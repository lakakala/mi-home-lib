#pragma once

#include <cstdint>
#include <string>

#include "miio/crypto.h"
#include "miio/errors.h"
#include "miio/packet.h"

namespace miio {

/// A decrypted, verified miio packet.
struct DecryptedPacket {
    std::uint64_t device_id = 0;
    std::uint32_t stamp = 0;
    bytes payload;  // plaintext JSON
};

/// Build the 32-byte "hello" datagram sent during discovery/handshake.
///
/// Identical to what com.xiaomi.smarthome sends (libmiio.so hencrypt with the
/// all-0xFF token and no payload) and to python-miio's helobytes:
///   2131 0020 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
bytes make_hello();

/// Encrypt a JSON payload into a full wire datagram (header + checksum + cipher).
bytes encrypt_packet(std::uint64_t device_id, std::uint32_t stamp, const Token& token,
                     const bytes& plaintext);

/// Decrypt and verify a received datagram.
/// @throws ProtocolError on malformed input, checksum mismatch or bad padding.
DecryptedPacket decrypt_packet(const bytes& datagram, const Token& token);

/// Verify a datagram's checksum without decrypting (used by discovery for
/// hello responses that carry a plaintext JSON payload).
/// @throws ProtocolError on mismatch.
void verify_checksum(const bytes& datagram, const Token& token);

/// True if the datagram is a 32-byte hello response (header only, no payload).
inline bool is_bare_hello(const PacketHeader& h) { return h.length == kHeaderSize; }

}  // namespace miio
