#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "miio/cloud.h"  // SpecProperty / SpecValue (shared with the cloud API)
#include "miio/json.h"
#include "miio/rpc.h"

namespace miio {

/// High-level miot-spec RPC client (get_properties / set_properties / action),
/// the protocol used by current Mi Home versions for local control.
class MiotDevice : public Device {
public:
    using Device::Device;

    /// Read properties. Returns the "result" array of the RPC response.
    std::vector<json> get_properties(const std::vector<SpecProperty>& props,
                                     int timeout_ms = 5000);

    /// Write properties.
    std::vector<json> set_properties(const std::vector<SpecValue>& props,
                                     int timeout_ms = 5000);

    /// Invoke an action (service method) with input arguments.
    json action(std::uint16_t siid, std::uint16_t aiid, const json& in,
                int timeout_ms = 5000);

    /// Raw miot call: arbitrary method over {"did", ...} params. The device id
    /// is filled in automatically.
    json call(const std::string& method, const json& params, int timeout_ms = 5000);

private:
    /// miot RPCs are addressed by did string; the RPC layer targets the device
    /// by IP, so the did in params is informational.
    std::string did_string() const;
};

}  // namespace miio
