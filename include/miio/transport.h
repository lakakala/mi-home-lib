#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "miio/errors.h"
#include "miio/md5.h"

namespace miio {

/// Minimal blocking UDP socket with timeouts (POSIX).
class UdpSocket {
public:
    /// Create an unbound UDP socket (reuse-address enabled).
    /// @throws NetworkError on failure.
    UdpSocket();
    ~UdpSocket();

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;
    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;

    /// Enable/disable SO_BROADCAST (default off).
    void set_broadcast(bool enabled);

    /// Send a datagram to ip:port. `ip` may be "255.255.255.255".
    /// @throws NetworkError on failure.
    void send_to(const std::string& ip, std::uint16_t port, const bytes& data);

    /// Block up to `timeout_ms` for a datagram.
    /// @returns (data, ip, port), or nullopt on timeout.
    /// @throws NetworkError on socket error.
    std::optional<std::tuple<bytes, std::string, std::uint16_t>> recv_from(int timeout_ms);

private:
    int fd_ = -1;
};

}  // namespace miio
