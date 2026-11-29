#include "miio/crypto.h"

#include <stdexcept>

// tiny-AES (public domain, kokke/tiny-AES-c). AES128 only.
#define AES128 1
extern "C" {
#include "tiny-AES/aes.h"
}

namespace miio {

void aes128_cbc_encrypt(const Block16& key, const Block16& iv, bytes& buf) {
    if (buf.size() % 16 != 0) {
        throw std::invalid_argument("AES-CBC input must be a multiple of 16 bytes");
    }
    if (buf.empty()) return;
    struct AES_ctx ctx;
    AES_init_ctx_iv(&ctx, key.data(), iv.data());
    AES_CBC_encrypt_buffer(&ctx, buf.data(), static_cast<std::uint32_t>(buf.size()));
}

void aes128_cbc_decrypt(const Block16& key, const Block16& iv, bytes& buf) {
    if (buf.size() % 16 != 0) {
        throw std::invalid_argument("AES-CBC input must be a multiple of 16 bytes");
    }
    if (buf.empty()) return;
    struct AES_ctx ctx;
    AES_init_ctx_iv(&ctx, key.data(), iv.data());
    AES_CBC_decrypt_buffer(&ctx, buf.data(), static_cast<std::uint32_t>(buf.size()));
}

bytes pkcs7_pad(const bytes& data, std::size_t block_size) {
    std::size_t pad_len = block_size - (data.size() % block_size);
    bytes out = data;
    out.resize(data.size() + pad_len, static_cast<std::uint8_t>(pad_len));
    return out;
}

bytes pkcs7_unpad(const bytes& data, std::size_t block_size) {
    if (data.empty() || data.size() % block_size != 0) {
        throw std::invalid_argument("invalid padded size");
    }
    std::size_t pad_len = data.back();
    if (pad_len == 0 || pad_len > block_size || pad_len > data.size()) {
        throw std::invalid_argument("invalid padding length");
    }
    for (std::size_t i = data.size() - pad_len; i < data.size(); ++i) {
        if (data[i] != pad_len) throw std::invalid_argument("invalid padding bytes");
    }
    return bytes(data.begin(), data.end() - static_cast<std::ptrdiff_t>(pad_len));
}

}  // namespace miio
