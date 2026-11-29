// Discover Mi Home devices on the LAN.
// Usage: miio_discover [timeout_ms] [target_ip]
#include <cstdio>
#include <cstdlib>
#include <string>

#include "miio/miio.h"

int main(int argc, char** argv) {
    int timeout_ms = argc > 1 ? std::atoi(argv[1]) : 5000;
    std::string target = argc > 2 ? argv[2] : "";

    std::printf("discovering (timeout %d ms)...\n", timeout_ms);
    auto devices = miio::discover(timeout_ms, target);
    std::printf("found %zu device(s)\n", devices.size());
    for (const auto& d : devices) {
        std::printf("  %-16s did=%-12llu stamp=%-10u model=%s\n", d.ip.c_str(),
                    static_cast<unsigned long long>(d.did), d.stamp,
                    d.model.value_or("?").c_str());
        if (d.mac) std::printf("      mac=%s\n", d.mac->c_str());
        if (d.token) std::printf("      token=%s (unbound)\n", d.token->c_str());
        if (d.payload) std::printf("      payload=%s\n", d.payload->c_str());
    }
    return 0;
}
