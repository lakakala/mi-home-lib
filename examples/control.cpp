// Miot-spec property read/write example.
// Usage: miio_control <ip> <token-hex> get <siid> <piid>
//        miio_control <ip> <token-hex> set <siid> <piid> <json-value>
#include <cstdio>
#include <cstdlib>

#include "miio/miio.h"

int main(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr,
                     "usage: %s <ip> <token-hex> get <siid> <piid>\n"
                     "       %s <ip> <token-hex> set <siid> <piid> <json-value>\n",
                     argv[0], argv[0]);
        return 2;
    }
    try {
        miio::MiotDevice dev(argv[1], miio::parse_token(argv[2]));
        dev.handshake();
        std::printf("device id: %llu\n",
                    static_cast<unsigned long long>(dev.device_id()));

        std::string op = argv[3];
        miio::SpecProperty p{static_cast<std::uint16_t>(std::atoi(argv[4])),
                             static_cast<std::uint16_t>(std::atoi(argv[5]))};
        if (op == "get") {
            auto result = dev.get_properties({p});
            std::printf("get_properties: %s\n", miio::json(result).dump(2).c_str());
        } else if (op == "set" && argc > 6) {
            miio::SpecValue v{p.siid, p.piid, miio::json::parse(argv[6])};
            auto result = dev.set_properties({v});
            std::printf("set_properties: %s\n", miio::json(result).dump(2).c_str());
        } else {
            std::fprintf(stderr, "bad arguments\n");
            return 2;
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
