// QR-login to the Xiaomi cloud and list devices.
// Usage: miio_cloud_list [country=CN]
#include <cstdio>
#include <cstdlib>

#include "miio/miio.h"
#include "qr_login.h"

int main(int argc, char** argv) {
    const std::string country = argc > 1 ? argv[1] : "CN";
    try {
        miio::CloudClient client = qr_login_flow(country);

        auto devices = client.device_list();
        std::printf("\nfound %zu device(s):\n", devices.size());
        for (const auto& d : devices) {
            std::printf("  %-18s model=%-24s name=%s%s\n", d.did.c_str(), d.model.c_str(),
                        d.name.c_str(), d.online ? "" : " (offline)");
            if (!d.token.empty()) std::printf("      token=%s localip=%s\n", d.token.c_str(),
                                              d.localip.c_str());
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
