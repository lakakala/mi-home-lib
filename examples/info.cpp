// Query miIO.info from a device.
// Usage: miio_info <ip> <token-hex>
#include <cstdio>
#include <cstdlib>

#include "miio/miio.h"

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <ip> <token-hex-32>\n", argv[0]);
        return 2;
    }
    try {
        miio::Device dev(argv[1], miio::parse_token(argv[2]));
        dev.handshake();
        std::printf("device id: %llu, stamp: %u\n",
                    static_cast<unsigned long long>(dev.device_id()), dev.stamp());
        miio::json info = dev.send("miIO.info", miio::json::array());
        std::printf("miIO.info:\n%s\n", info.dump(2).c_str());
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
