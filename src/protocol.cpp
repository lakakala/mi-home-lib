#include "miio/protocol.h"

#include <algorithm>

namespace miio {

bytes make_hello() {
    bytes hello(32, 0xff);
    hello[0] = 0x21;
    hello[1] = 0x31;
    hello[2] = 0x00;
    hello[3] = 0x20;
    return hello;
}

bytes encrypt_packet(std::uint64_t device_id, std::uint32_t stamp, const Token& token,
                     const bytes& plaintext) {
    const CipherKey ck = cipher_key(token);
    bytes cipher = pkcs7_pad(plaintext);
    aes128_cbc_encrypt(ck.key, ck.iv, cipher);

    bytes head = build_head(device_id, stamp, static_cast<std::uint16_t>(cipher.size()));
    Block16 checksum = compute_checksum(head, token, cipher);

    bytes out;
    out.reserve(kHeaderSize + cipher.size());
    out.insert(out.end(), head.begin(), head.end());
    out.insert(out.end(), checksum.begin(), checksum.end());
    out.insert(out.end(), cipher.begin(), cipher.end());
    return out;
}

void verify_checksum(const bytes& datagram, const Token& token) {
    auto h = parse_header(datagram.data(), datagram.size());
    if (!h) throw ProtocolError("bad packet header");
    const std::size_t payload_len = h->length - kHeaderSize;
    if (datagram.size() < h->length) throw ProtocolError("truncated packet");

    bytes head(datagram.begin(), datagram.begin() + 16);
    bytes payload(datagram.begin() + kHeaderSize, datagram.begin() + h->length);
    Block16 want = compute_checksum(head, token, payload);
    if (want != h->checksum) throw ProtocolError("checksum mismatch");
}

DecryptedPacket decrypt_packet(const bytes& datagram, const Token& token) {
    auto h = parse_header(datagram.data(), datagram.size());
    if (!h) throw ProtocolError("bad packet header");
    const std::size_t payload_len = h->length - kHeaderSize;
    if (datagram.size() < h->length) throw ProtocolError("truncated packet");
    if (payload_len % 16 != 0) throw ProtocolError("ciphertext not block-aligned");

    bytes head(datagram.begin(), datagram.begin() + 16);
    bytes cipher(datagram.begin() + kHeaderSize, datagram.begin() + h->length);
    Block16 want = compute_checksum(head, token, cipher);
    if (want != h->checksum) throw ProtocolError("checksum mismatch");

    const CipherKey ck = cipher_key(token);
    aes128_cbc_decrypt(ck.key, ck.iv, cipher);
    bytes plain;
    try {
        plain = pkcs7_unpad(cipher);
    } catch (const std::invalid_argument&) {
        throw ProtocolError("bad padding");
    }

    return DecryptedPacket{h->device_id, h->stamp, std::move(plain)};
}

}  // namespace miio
