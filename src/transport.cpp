#include "miio/transport.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace miio {

UdpSocket::UdpSocket() {
    fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd_ < 0) throw NetworkError(std::string("socket: ") + std::strerror(errno));
    int one = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
}

UdpSocket::~UdpSocket() {
    if (fd_ >= 0) ::close(fd_);
}

UdpSocket::UdpSocket(UdpSocket&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }

UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept {
    if (this != &other) {
        if (fd_ >= 0) ::close(fd_);
        fd_ = other.fd_;
        other.fd_ = -1;
    }
    return *this;
}

void UdpSocket::set_broadcast(bool enabled) {
    int one = enabled ? 1 : 0;
    ::setsockopt(fd_, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
}

void UdpSocket::send_to(const std::string& ip, std::uint16_t port, const bytes& data) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        throw NetworkError("invalid IP address: " + ip);
    }
    ssize_t n = ::sendto(fd_, data.data(), data.size(), 0,
                         reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    if (n < 0) throw NetworkError(std::string("sendto: ") + std::strerror(errno));
}

std::optional<std::tuple<bytes, std::string, std::uint16_t>> UdpSocket::recv_from(
    int timeout_ms) {
    pollfd pfd{fd_, POLLIN, 0};
    int r = ::poll(&pfd, 1, timeout_ms);
    if (r == 0) return std::nullopt;
    if (r < 0) {
        if (errno == EINTR) return std::nullopt;
        throw NetworkError(std::string("poll: ") + std::strerror(errno));
    }

    bytes buf(65535);
    sockaddr_in addr{};
    socklen_t addr_len = sizeof(addr);
    ssize_t n = ::recvfrom(fd_, buf.data(), buf.size(), 0,
                           reinterpret_cast<sockaddr*>(&addr), &addr_len);
    if (n < 0) throw NetworkError(std::string("recvfrom: ") + std::strerror(errno));
    buf.resize(static_cast<std::size_t>(n));

    char ipbuf[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &addr.sin_addr, ipbuf, sizeof(ipbuf));
    return std::make_tuple(std::move(buf), std::string(ipbuf), ntohs(addr.sin_port));
}

}  // namespace miio
