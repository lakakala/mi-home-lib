#include "miio/rpc.h"

#include <cmath>

#include "miio/protocol.h"
#include "miio/transport.h"

namespace miio {

namespace {
constexpr int kStampValiditySec = 6;   // matches app's eu9 cache window
constexpr int kRetries = 3;            // matches app's 3 rpc attempts
constexpr std::uint16_t kPort = 54321;
}  // namespace

Device::Device(std::string ip, Token token, std::uint64_t did)
    : ip_(std::move(ip)), token_(token), device_id_(did) {}

void Device::handshake(int timeout_ms) {
    UdpSocket sock;
    const bytes hello = make_hello();
    for (int attempt = 0; attempt < kRetries; ++attempt) {
        sock.send_to(ip_, kPort, hello);
        auto pkt = sock.recv_from(timeout_ms);
        if (!pkt) {
            if (attempt == kRetries - 1) {
                throw TimeoutError("no hello response from " + ip_);
            }
            continue;
        }
        const bytes& data = std::get<0>(*pkt);
        auto h = parse_header(data.data(), data.size());
        if (!h) continue;  // ignore foreign traffic
        device_id_ = h->device_id;
        stamp_ = h->stamp;
        stamp_time_ = std::chrono::steady_clock::now();
        return;
    }
    throw TimeoutError("no valid hello response from " + ip_);
}

void Device::ensure_stamp(int timeout_ms) {
    const bool have_recent = stamp_ != 0 &&
                             std::chrono::steady_clock::now() - stamp_time_ <
                                 std::chrono::seconds(kStampValiditySec);
    if (!have_recent) handshake(timeout_ms);
}

DecryptedPacket Device::exchange(const bytes& plaintext, int timeout_ms) {
    UdpSocket sock;
    bytes datagram = encrypt_packet(device_id_, stamp_, token_, plaintext);
    sock.send_to(ip_, kPort, datagram);

    auto pkt = sock.recv_from(timeout_ms);
    if (!pkt) throw TimeoutError("no response from " + ip_);
    return decrypt_packet(std::get<0>(*pkt), token_);
}

json Device::send_request(const json& request, int timeout_ms) {
    std::lock_guard<std::mutex> lock(io_mutex_);

    const int id = next_id_.fetch_add(1);
    json req = request;
    req["id"] = id;
    const bytes plaintext(req.dump().begin(), req.dump().end());

    TimeoutError last_timeout("timeout");
    for (int attempt = 0; attempt < kRetries; ++attempt) {
        ensure_stamp(timeout_ms);
        try {
            DecryptedPacket resp = exchange(plaintext, timeout_ms);
            json r = json::parse(std::string(resp.payload.begin(), resp.payload.end()));
            if (r.value("id", -1) != id) continue;  // stale reply, retry receive
            if (r.contains("error")) {
                const auto& e = r["error"];
                throw DeviceError(e.value("code", -1), e.value("message", "device error"));
            }
            return r;
        } catch (const TimeoutError& te) {
            last_timeout = te;
        }
    }
    throw last_timeout;
}

json Device::send(const std::string& method, const json& params, int timeout_ms) {
    json req;
    req["method"] = method;
    req["params"] = params;
    json resp = send_request(req, timeout_ms);
    if (resp.contains("result")) return resp["result"];
    return json();
}

}  // namespace miio
