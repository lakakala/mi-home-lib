#include "miio/miot.h"

namespace miio {

std::string MiotDevice::did_string() const { return std::to_string(device_id()); }

std::vector<json> MiotDevice::get_properties(const std::vector<SpecProperty>& props,
                                             int timeout_ms) {
    json params = json::array();
    for (const auto& p : props) {
        params.push_back({{"did", did_string()}, {"siid", p.siid}, {"piid", p.piid}});
    }
    json result = send("get_properties", params, timeout_ms);
    return result.is_array() ? result.get<std::vector<json>>() : std::vector<json>{result};
}

std::vector<json> MiotDevice::set_properties(const std::vector<SpecValue>& props,
                                             int timeout_ms) {
    json params = json::array();
    for (const auto& p : props) {
        params.push_back(
            {{"did", did_string()}, {"siid", p.siid}, {"piid", p.piid}, {"value", p.value}});
    }
    json result = send("set_properties", params, timeout_ms);
    return result.is_array() ? result.get<std::vector<json>>() : std::vector<json>{result};
}

json MiotDevice::action(std::uint16_t siid, std::uint16_t aiid, const json& in,
                        int timeout_ms) {
    json params = {{"did", did_string()}, {"siid", siid}, {"aiid", aiid}, {"in", in}};
    return send("action", params, timeout_ms);
}

json MiotDevice::call(const std::string& method, const json& params, int timeout_ms) {
    return send(method, params, timeout_ms);
}

}  // namespace miio
