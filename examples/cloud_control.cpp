// QR-login and control a device through the Xiaomi cloud (miot-spec or raw RPC).
// Usage:
//   miio_cloud_control get <did> <siid> <piid>
//   miio_cloud_control set <did> <siid> <piid> <json-value>
//   miio_cloud_control rpc <did> <method> [params-json]
#include <cstdio>
#include <cstdlib>

#include "miio/miio.h"
#include "qr_login.h"

int main(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr,
                     "usage:\n"
                     "  %s get <did> <siid> <piid>\n"
                     "  %s set <did> <siid> <piid> <json-value>\n"
                     "  %s rpc <did> <method> [params-json]\n",
                     argv[0], argv[0], argv[0]);
        return 2;
    }
    try {
        miio::CloudClient client = qr_login_flow();
        const std::string op = argv[1];
        const std::string did = argv[2];

        if (op == "get") {
            miio::SpecProperty p{static_cast<std::uint16_t>(std::atoi(argv[3])),
                                 static_cast<std::uint16_t>(std::atoi(argv[4]))};
            std::printf("get_properties: %s\n",
                        client.get_properties(did, {p}).dump(2).c_str());
        } else if (op == "set") {
            miio::SpecValue v{static_cast<std::uint16_t>(std::atoi(argv[3])),
                              static_cast<std::uint16_t>(std::atoi(argv[4])),
                              miio::json::parse(argv[5])};
            std::printf("set_properties: %s\n",
                        client.set_properties(did, {v}).dump(2).c_str());
        } else if (op == "rpc") {
            miio::json params = argc > 5 ? miio::json::parse(argv[5]) : miio::json::array();
            std::printf("device_rpc: %s\n",
                        client.device_rpc(did, argv[3], params).dump(2).c_str());
        } else {
            std::fprintf(stderr, "unknown op %s\n", op.c_str());
            return 2;
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
