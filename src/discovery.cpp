#include "miio/discovery.h"

#include <chrono>
#include <map>

#include "miio/json.h"
#include "miio/packet.h"
#include "miio/protocol.h"
#include "miio/transport.h"

namespace miio {

std::vector<DeviceInfo> discover(int timeout_ms, const std::string& target_ip) {
    UdpSocket sock;
    sock.set_broadcast(true);
    const std::string addr = target_ip.empty() ? "255.255.255.255" : target_ip;

    const bytes hello = make_hello();
    for (int i = 0; i < 3; ++i) sock.send_to(addr, kMiioPort, hello);

    std::map<std::string, DeviceInfo> seen;  // dedupe by ip
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    while (std::chrono::steady_clock::now() < deadline) {
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        auto pkt = sock.recv_from(static_cast<int>(remaining.count()));
        if (!pkt) break;

        auto& [data, ip, port] = *pkt;
        auto h = parse_header(data.data(), data.size());
        if (!h) continue;  // not a miio packet

        DeviceInfo info;
        info.ip = ip;
        info.port = port;
        info.did = h->device_id;
        info.stamp = h->stamp;

        if (h->length > kHeaderSize) {
            const std::size_t plen = h->length - kHeaderSize;
            std::string payload(reinterpret_cast<const char*>(data.data() + kHeaderSize), plen);
            try {
                nlohmann::json j = nlohmann::json::parse(payload);
                info.payload = payload;
                if (j.contains("params")) {
                    const auto& p = j["params"];
                    if (p.contains("model")) info.model = p["model"].get<std::string>();
                    if (p.contains("mac")) info.mac = p["mac"].get<std::string>();
                    if (p.contains("token")) info.token = p["token"].get<std::string>();
                }
                if (j.contains("bind_status")) info.bind_status = j["bind_status"].get<bool>();
            } catch (const std::exception&) {
                // Encrypted or non-JSON payload (bound device); header data only.
            }
        }
        seen[ip] = std::move(info);
    }

    std::vector<DeviceInfo> out;
    out.reserve(seen.size());
    for (auto& [ip, info] : seen) out.push_back(std::move(info));
    return out;
}

}  // namespace miio
