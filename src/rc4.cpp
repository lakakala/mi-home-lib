#include "miio/rc4.h"

namespace miio {

Rc4::Rc4(const std::uint8_t* key, std::size_t key_len) noexcept {
    for (int i = 0; i < 256; ++i) s_[i] = static_cast<std::uint8_t>(i);
    int j = 0;
    for (int i = 0; i < 256; ++i) {
        j = (j + s_[i] + key[i % key_len]) & 0xff;
        std::swap(s_[i], s_[j]);
    }
}

void Rc4::crypt(std::uint8_t* data, std::size_t len) noexcept {
    for (std::size_t n = 0; n < len; ++n) {
        i_ = (i_ + 1) & 0xff;
        j_ = (j_ + s_[i_]) & 0xff;
        std::swap(s_[i_], s_[j_]);
        data[n] ^= s_[(s_[i_] + s_[j_]) & 0xff];
    }
}

bytes Rc4::crypt(const bytes& data) noexcept {
    bytes out = data;
    crypt(out.data(), out.size());
    return out;
}

void Rc4::drop(std::size_t n) noexcept {
    for (std::size_t k = 0; k < n; ++k) {
        i_ = (i_ + 1) & 0xff;
        j_ = (j_ + s_[i_]) & 0xff;
        std::swap(s_[i_], s_[j_]);
    }
}

}  // namespace miio
