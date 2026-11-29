#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace miio {

constexpr std::uint16_t kMiioPort = 54321;

/// Information about a device that answered a discovery hello.
struct DeviceInfo {
    std::string ip;
    std::uint16_t port = kMiioPort;
    std::uint64_t did = 0;
    std::uint32_t stamp = 0;
    std::optional<std::string> model;
    std::optional<std::string> mac;
    /// Present when the device is unbound (setup mode) — the plaintext hello
    /// payload then contains the device token.
    std::optional<std::string> token;
    bool bind_status = true;
    std::optional<std::string> payload;  // raw JSON payload if any
};

/// Discover devices on the LAN by broadcasting a hello on UDP 54321.
///
/// @param timeout_ms how long to listen for responses
/// @param target_ip  optional unicast address ("192.168.1.42"); when empty,
///                   the hello is sent to 255.255.255.255
std::vector<DeviceInfo> discover(int timeout_ms = 5000, const std::string& target_ip = "");

}  // namespace miio
