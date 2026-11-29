#include "miio/miio_c.h"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "miio/cloud.h"
#include "miio/errors.h"
#include "miio/json.h"
#include "qrcodegen/qrcodegen.hpp"

struct miio_qr_login {
    miio::QrLogin inner;
    explicit miio_qr_login(miio::QrLogin&& l) : inner(std::move(l)) {}
};

struct miio_cloud_client {
    miio::CloudClient inner;
    explicit miio_cloud_client(miio::CloudClient&& c) : inner(std::move(c)) {}
};

namespace {

constexpr const char* kMiioCVersion = "0.3.0";

char* dup_string(const std::string& s) {
    char* buf = static_cast<char*>(std::malloc(s.size() + 1));
    if (!buf) return nullptr;
    if (!s.empty()) std::memcpy(buf, s.data(), s.size());
    buf[s.size()] = '\0';
    return buf;
}

void set_error(char** out_error, const std::string& msg) {
    if (out_error) {
        *out_error = dup_string(msg);
    }
}

void clear_out_ptr(char** p) {
    if (p) *p = nullptr;
}

miio_status_t translate_exception(const std::exception& e, char** out_error) {
    set_error(out_error, e.what() ? e.what() : "unknown error");
    if (dynamic_cast<const miio::CancelledError*>(&e)) return MIIO_ERR_CANCELLED;
    if (dynamic_cast<const miio::TimeoutError*>(&e)) return MIIO_ERR_TIMEOUT;
    if (dynamic_cast<const miio::NetworkError*>(&e)) return MIIO_ERR_NETWORK;
    if (dynamic_cast<const miio::ProtocolError*>(&e)) return MIIO_ERR_PROTOCOL;
    if (dynamic_cast<const miio::DeviceError*>(&e)) return MIIO_ERR_DEVICE;
    if (dynamic_cast<const std::invalid_argument*>(&e)) return MIIO_ERR_INVALID_ARG;
    if (dynamic_cast<const miio::json::exception*>(&e)) return MIIO_ERR_INVALID_ARG;
    if (dynamic_cast<const miio::Error*>(&e)) {
        std::string what = e.what() ? e.what() : "";
        if (what.find("403") != std::string::npos ||
            what.find("not logged in") != std::string::npos ||
            what.find("service token") != std::string::npos) {
            return MIIO_ERR_AUTH;
        }
        return MIIO_ERR_UNKNOWN;
    }
    return MIIO_ERR_UNKNOWN;
}

miio::json credentials_to_json(const miio::Credentials& c) {
    return miio::json{
        {"user_id", c.user_id},
        {"ssecurity", c.ssecurity},
        {"cuser_id", c.cuser_id},
        {"pass_token", c.pass_token},
        {"service_token", c.service_token},
        {"country", c.country.empty() ? "CN" : c.country},
    };
}

std::string json_str(const miio::json& j, const char* key, const std::string& fallback = "") {
    auto it = j.find(key);
    if (it == j.end() || !it->is_string()) return fallback;
    return it->get<std::string>();
}

miio_qr_status_t map_qr_status(miio::QrLoginStatus s) {
    switch (s) {
        case miio::QrLoginStatus::Confirmed: return MIIO_QR_CONFIRMED;
        case miio::QrLoginStatus::Waiting: return MIIO_QR_WAITING;
        case miio::QrLoginStatus::Expired: return MIIO_QR_EXPIRED;
        case miio::QrLoginStatus::Cancelled: return MIIO_QR_CANCELLED;
        case miio::QrLoginStatus::Error: return MIIO_QR_ERROR;
    }
    return MIIO_QR_ERROR;
}

}  // namespace

extern "C" {

MIIO_C_API const char* miio_c_version(void) { return kMiioCVersion; }

MIIO_C_API void miio_string_free(char* str) { std::free(str); }

MIIO_C_API void miio_bytes_free(uint8_t* data) { std::free(data); }

MIIO_C_API miio_status_t miio_qr_encode_modules(
    const char* text,
    int* out_size,
    uint8_t** out_modules,
    char** out_error) {
    clear_out_ptr(out_error);
    if (out_size) *out_size = 0;
    if (out_modules) *out_modules = nullptr;
    if (!text || !text[0] || !out_size || !out_modules) {
        set_error(out_error, "invalid argument to miio_qr_encode_modules");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        const qrcodegen::QrCode qr =
            qrcodegen::QrCode::encodeText(text, qrcodegen::QrCode::Ecc::MEDIUM);
        const int size = qr.getSize();
        const size_t total = static_cast<size_t>(size) * static_cast<size_t>(size);
        uint8_t* buf = static_cast<uint8_t*>(std::malloc(total));
        if (!buf) {
            set_error(out_error, "out of memory");
            return MIIO_ERR_UNKNOWN;
        }
        for (int y = 0; y < size; ++y) {
            for (int x = 0; x < size; ++x) {
                buf[static_cast<size_t>(y) * static_cast<size_t>(size) + static_cast<size_t>(x)] =
                    qr.getModule(x, y) ? 1 : 0;
            }
        }
        *out_size = size;
        *out_modules = buf;
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_qr_login_begin(
    const char* country,
    miio_qr_login_t** out_login,
    char** out_qr_content,
    char** out_login_url,
    char** out_error) {
    clear_out_ptr(out_qr_content);
    clear_out_ptr(out_login_url);
    clear_out_ptr(out_error);
    if (out_login) *out_login = nullptr;
    if (!out_login) {
        set_error(out_error, "out_login is null");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        std::string region = (country && country[0]) ? std::string(country) : "CN";
        miio::QrLogin session = miio::QrLogin::begin(region);
        auto handle = std::make_unique<miio_qr_login>(std::move(session));
        if (out_qr_content) *out_qr_content = dup_string(handle->inner.qr_content());
        if (out_login_url) *out_login_url = dup_string(handle->inner.login_url());
        *out_login = handle.release();
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_qr_login_poll(
    miio_qr_login_t* login,
    int timeout_ms,
    miio_qr_status_t* out_qr_status,
    char** out_error) {
    clear_out_ptr(out_error);
    if (out_qr_status) *out_qr_status = MIIO_QR_ERROR;
    if (!login || !out_qr_status) {
        set_error(out_error, "invalid argument to miio_qr_login_poll");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        int effective_timeout = timeout_ms > 0 ? timeout_ms : 300000;
        miio::QrLoginStatus st = login->inner.poll(effective_timeout);
        *out_qr_status = map_qr_status(st);
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API void miio_qr_login_cancel(miio_qr_login_t* login) {
    if (login) {
        login->inner.cancel();
    }
}

MIIO_C_API miio_status_t miio_qr_login_get_credentials_json(
    const miio_qr_login_t* login,
    char** out_creds_json,
    char** out_error) {
    clear_out_ptr(out_creds_json);
    clear_out_ptr(out_error);
    if (!login || !out_creds_json) {
        set_error(out_error, "invalid argument to miio_qr_login_get_credentials_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        const auto& c = login->inner.credentials();
        if (c.user_id.empty() || c.service_token.empty()) {
            set_error(out_error, "QR login is not confirmed yet");
            return MIIO_ERR_AUTH;
        }
        *out_creds_json = dup_string(credentials_to_json(c).dump());
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_qr_login_to_client(
    miio_qr_login_t* login,
    miio_cloud_client_t** out_client,
    char** out_error) {
    clear_out_ptr(out_error);
    if (out_client) *out_client = nullptr;
    if (!login || !out_client) {
        set_error(out_error, "invalid argument to miio_qr_login_to_client");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        const auto& c = login->inner.credentials();
        if (c.user_id.empty() || c.service_token.empty()) {
            set_error(out_error, "QR login is not confirmed yet");
            return MIIO_ERR_AUTH;
        }
        const miio::QrLogin& const_ref = login->inner;
        miio::CloudClient client = const_ref.to_client();
        *out_client = new miio_cloud_client(std::move(client));
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API void miio_qr_login_destroy(miio_qr_login_t* login) { delete login; }

MIIO_C_API miio_status_t miio_client_from_credentials_json(
    const char* creds_json,
    miio_cloud_client_t** out_client,
    char** out_error) {
    clear_out_ptr(out_error);
    if (out_client) *out_client = nullptr;
    if (!creds_json || !creds_json[0] || !out_client) {
        set_error(out_error, "invalid argument to miio_client_from_credentials_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        miio::json j = miio::json::parse(creds_json);
        if (!j.is_object()) {
            set_error(out_error, "credentials JSON must be an object");
            return MIIO_ERR_INVALID_ARG;
        }
        miio::Credentials c;
        c.user_id = json_str(j, "user_id");
        c.ssecurity = json_str(j, "ssecurity");
        c.cuser_id = json_str(j, "cuser_id");
        c.pass_token = json_str(j, "pass_token");
        c.service_token = json_str(j, "service_token");
        c.country = json_str(j, "country", "CN");
        if (c.user_id.empty() || c.ssecurity.empty() || c.service_token.empty()) {
            set_error(out_error, "credentials JSON missing required fields (user_id, ssecurity, service_token)");
            return MIIO_ERR_INVALID_ARG;
        }
        miio::CloudClient client = miio::CloudClient::from_credentials(c);
        *out_client = new miio_cloud_client(std::move(client));
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_client_device_list_json(
    miio_cloud_client_t* client,
    char** out_devices_json,
    char** out_error) {
    clear_out_ptr(out_devices_json);
    clear_out_ptr(out_error);
    if (!client || !out_devices_json) {
        set_error(out_error, "invalid argument to miio_client_device_list_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        auto devices = client->inner.device_list();
        miio::json arr = miio::json::array();
        for (const auto& d : devices) {
            arr.push_back({
                {"did", d.did},
                {"model", d.model},
                {"name", d.name},
                {"localip", d.localip},
                {"token", d.token},
                {"parent_id", d.parent_id},
                {"spec_type", d.spec_type},
                {"online", d.online},
            });
        }
        *out_devices_json = dup_string(arr.dump());
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_client_get_properties_json(
    miio_cloud_client_t* client,
    const char* did,
    const char* props_json,
    char** out_result_json,
    char** out_error) {
    clear_out_ptr(out_result_json);
    clear_out_ptr(out_error);
    if (!client || !did || !did[0] || !props_json || !out_result_json) {
        set_error(out_error, "invalid argument to miio_client_get_properties_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        miio::json arr = miio::json::parse(props_json);
        if (!arr.is_array()) {
            set_error(out_error, "props_json must be a JSON array");
            return MIIO_ERR_INVALID_ARG;
        }
        std::vector<miio::SpecProperty> props;
        props.reserve(arr.size());
        for (const auto& item : arr) {
            props.push_back(miio::SpecProperty{
                item.at("siid").get<std::uint16_t>(),
                item.at("piid").get<std::uint16_t>(),
            });
        }
        miio::json res = client->inner.get_properties(did, props);
        *out_result_json = dup_string(res.dump());
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_client_set_properties_json(
    miio_cloud_client_t* client,
    const char* did,
    const char* props_json,
    char** out_result_json,
    char** out_error) {
    clear_out_ptr(out_result_json);
    clear_out_ptr(out_error);
    if (!client || !did || !did[0] || !props_json || !out_result_json) {
        set_error(out_error, "invalid argument to miio_client_set_properties_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        miio::json arr = miio::json::parse(props_json);
        if (!arr.is_array()) {
            set_error(out_error, "props_json must be a JSON array");
            return MIIO_ERR_INVALID_ARG;
        }
        std::vector<miio::SpecValue> props;
        props.reserve(arr.size());
        for (const auto& item : arr) {
            props.push_back(miio::SpecValue{
                item.at("siid").get<std::uint16_t>(),
                item.at("piid").get<std::uint16_t>(),
                item.at("value"),
            });
        }
        miio::json res = client->inner.set_properties(did, props);
        *out_result_json = dup_string(res.dump());
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_client_action_json(
    miio_cloud_client_t* client,
    const char* did,
    uint16_t siid,
    uint16_t aiid,
    const char* in_json,
    char** out_result_json,
    char** out_error) {
    clear_out_ptr(out_result_json);
    clear_out_ptr(out_error);
    if (!client || !did || !did[0] || !out_result_json) {
        set_error(out_error, "invalid argument to miio_client_action_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        miio::json in = (in_json && in_json[0]) ? miio::json::parse(in_json) : miio::json::array();
        miio::json res = client->inner.action(did, siid, aiid, in);
        *out_result_json = dup_string(res.dump());
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_client_device_rpc_json(
    miio_cloud_client_t* client,
    const char* did,
    const char* method,
    const char* params_json,
    char** out_result_json,
    char** out_error) {
    clear_out_ptr(out_result_json);
    clear_out_ptr(out_error);
    if (!client || !did || !did[0] || !method || !method[0] || !out_result_json) {
        set_error(out_error, "invalid argument to miio_client_device_rpc_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        miio::json params =
            (params_json && params_json[0]) ? miio::json::parse(params_json) : miio::json::array();
        miio::json res = client->inner.device_rpc(did, method, params);
        *out_result_json = dup_string(res.dump());
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API miio_status_t miio_client_call_json(
    miio_cloud_client_t* client,
    const char* path,
    const char* method,
    const char* params_json,
    char** out_result_json,
    char** out_error) {
    clear_out_ptr(out_result_json);
    clear_out_ptr(out_error);
    if (!client || !path || !path[0] || !method || !method[0] || !out_result_json) {
        set_error(out_error, "invalid argument to miio_client_call_json");
        return MIIO_ERR_INVALID_ARG;
    }
    try {
        std::map<std::string, std::string> params;
        if (params_json && params_json[0]) {
            miio::json j = miio::json::parse(params_json);
            if (!j.is_object()) {
                set_error(out_error, "params_json must be a JSON object");
                return MIIO_ERR_INVALID_ARG;
            }
            for (auto it = j.begin(); it != j.end(); ++it) {
                if (it.value().is_string()) {
                    params[it.key()] = it.value().get<std::string>();
                } else {
                    params[it.key()] = it.value().dump();
                }
            }
        }
        miio::json res = client->inner.call(path, method, params);
        *out_result_json = dup_string(res.dump());
        return MIIO_OK;
    } catch (const std::exception& e) {
        return translate_exception(e, out_error);
    }
}

MIIO_C_API void miio_client_destroy(miio_cloud_client_t* client) { delete client; }

}  // extern "C"
