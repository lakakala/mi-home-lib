#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>

#include "miio/json.h"
#include "miio/protocol.h"
#include "miio/types.h"

namespace miio {

/// A miio device: UDP RPC client with handshake/stamp handling.
///
/// Mirrors the app's behavior (com/xiaomi/miio/OooO00o.java):
///  - stamps are cached for 6 s and refreshed via hello when stale
///  - each RPC retries 3 times on timeout
///  - request JSON: {"id": N, "method": ..., "params": ...}
class Device {
public:
    /// @param ip    device IP address
    /// @param token 16-byte device token
    /// @param did   device id (learned via handshake if 0)
    Device(std::string ip, Token token, std::uint64_t did = 0);
    virtual ~Device() = default;

    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;

    /// Send a method call and return the "result" JSON object.
    /// @throws NetworkError, TimeoutError, ProtocolError, DeviceError
    json send(const std::string& method, const json& params, int timeout_ms = 5000);

    /// Send an arbitrary pre-built request JSON ({"method":...}), returning the
    /// full response object ({"id":..,"result":..}).
    json send_request(const json& request, int timeout_ms = 5000);

    /// Hello handshake: learn/refresh device id + timestamp.
    /// @throws TimeoutError, ProtocolError
    void handshake(int timeout_ms = 3000);

    std::uint64_t device_id() const noexcept { return device_id_; }
    std::uint32_t stamp() const noexcept { return stamp_; }
    const std::string& ip() const noexcept { return ip_; }
    const Token& token() const noexcept { return token_; }

protected:
    /// Exchange one datagram (encrypt request, decrypt response), no retries.
    DecryptedPacket exchange(const bytes& plaintext, int timeout_ms);

    std::string ip_;
    Token token_;

private:
    /// Refresh stamp via hello if the cached one is older than 6 s (app: eu9).
    void ensure_stamp(int timeout_ms);

    std::uint64_t device_id_;
    std::uint32_t stamp_ = 0;
    std::chrono::steady_clock::time_point stamp_time_{};
    std::atomic<int> next_id_{1};
    std::mutex io_mutex_;  // one request at a time, like the app's synchronized calls
};

}  // namespace miio
