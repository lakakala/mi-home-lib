#include "miio/cloud.h"

#include <string_view>

#include "miio/base64.h"
#include "miio/cloud_sign.h"

namespace miio {

CloudClient::CloudClient() { init_session_state(); }

CloudClient::~CloudClient() = default;

void CloudClient::init_session_state() {
    http_.set_cookie("sdkVersion", "3.8.6");
    http_.set_cookie("deviceId", std::string(6, 'a'));  // placeholder; not validated
    http_.set_cookie("channel", "MI_APP_STORE");
}

namespace {

/// Step 3 of the login flows: GET the sts location URL to obtain the
/// serviceToken cookie. Throws Error when the cookie is missing.
std::string exchange_service_token(HttpClient& http, const std::string& location) {
    HttpResponse r = http.request(location, "GET");
    std::string st = http.cookie("serviceToken");
    if (st.empty()) st = http.cookie("yetAnotherServiceToken");
    if (st.empty()) {
        throw Error("no serviceToken cookie in sts response (status " +
                    std::to_string(r.status) + ")");
    }
    return st;
}

/// Strip the "&&&START&&&" wrapper Xiaomi wraps JSON responses in.
std::string unwrap_body(const bytes& body) {
    std::string text(reinterpret_cast<const char*>(body.data()), body.size());
    constexpr std::string_view kWrapper = "&&&START&&&";
    if (text.rfind(kWrapper, 0) == 0) text = text.substr(kWrapper.size());
    return text;
}

std::string json_str(const json& obj, const char* key) {
    auto it = obj.find(key);
    if (it == obj.end() || !it->is_string()) return "";
    return it->get<std::string>();
}

bool json_bool(const json& obj, const char* key, bool fallback = false) {
    auto it = obj.find(key);
    if (it == obj.end() || !it->is_boolean()) return fallback;
    return it->get<bool>();
}

}  // namespace

QrLogin QrLogin::begin(const std::string& country) {
    QrLogin session;
    session.http_.set_cookie("deviceId", "abcdef1234567890");

    HttpResponse r = session.http_.request(
        "https://account.xiaomi.com/longPolling/loginUrl?sid=xiaomiio", "GET");
    if (r.status != 200) {
        throw Error("QR login URL request failed: HTTP " + std::to_string(r.status));
    }
    json j = json::parse(unwrap_body(r.body));
    if (j.value("code", -1) != 0) {
        throw Error("QR login URL request failed: " + j.dump());
    }
    session.lp_ = j.value("lp", "");
    session.qr_ = j.value("qr", "");
    session.login_url_ = j.value("loginUrl", "");
    if (session.lp_.empty() || session.qr_.empty()) {
        throw Error("QR login URL response missing lp/qr: " + j.dump());
    }
    session.creds_.country = country;
    return session;
}

void QrLogin::cancel() {
    if (cancel_) {
        cancel_->store(true, std::memory_order_release);
    }
}

QrLoginStatus QrLogin::poll(int timeout_ms) {
    if (lp_.empty()) throw Error("QrLogin::poll called before begin()");
    if (cancel_ && cancel_->load(std::memory_order_acquire)) {
        return QrLoginStatus::Cancelled;
    }

    HttpResponse r;
    try {
        r = http_.request(lp_, "GET", {}, {}, timeout_ms, cancel_.get());
    } catch (const CancelledError&) {
        return QrLoginStatus::Cancelled;
    } catch (const NetworkError&) {
        // The server holds the long poll up to 300 s; an interrupted/aborted
        // poll means "nothing happened yet" — re-polling the same lp URL is
        // usually still valid until the QR expires server-side.
        return QrLoginStatus::Waiting;
    }
    if (r.status != 200) return QrLoginStatus::Error;

    std::string text = unwrap_body(r.body);
    json j;
    try {
        j = json::parse(text);
    } catch (const std::exception&) {
        return QrLoginStatus::Waiting;  // non-JSON keepalive payloads: keep polling
    }

    auto creds = detail::parse_qr_login_result(j);
    if (!creds) {
        // code != 0 or missing fields: QR expired / cancelled.
        return QrLoginStatus::Expired;
    }

    creds->country = creds_.country;
    creds->service_token = exchange_service_token(http_, j.value("location", ""));
    creds_ = std::move(*creds);
    return QrLoginStatus::Confirmed;
}

CloudClient QrLogin::to_client() const& {
    CloudClient client;
    client.creds_ = creds_;
    return client;
}

CloudClient QrLogin::to_client() && {
    CloudClient client;
    client.creds_ = std::move(creds_);
    client.http_ = std::move(http_);
    return client;
}

CloudClient CloudClient::from_credentials(const Credentials& creds) {
    CloudClient client;
    client.creds_ = creds;
    return client;
}

bytes CloudClient::decrypt_response(const bytes& body, const std::string& nonce,
                                    const std::string& content_encoding) const {
    bytes decoded;
    try {
        decoded = base64_decode(std::string(reinterpret_cast<const char*>(body.data()),
                                            body.size()));
    } catch (const std::invalid_argument&) {
        throw ProtocolError("cloud response is not valid base64");
    }
    bytes plain = detail::rc4_decrypt(detail::signed_nonce(creds_.ssecurity, nonce), decoded);
    if (content_encoding.find("GZIP") != std::string::npos) {
        throw ProtocolError("gzip cloud responses unsupported; retry with identity encoding");
    }
    return plain;
}

json CloudClient::call(const std::string& path, const std::string& method,
                       const std::map<std::string, std::string>& params) {
    if (creds_.service_token.empty() || creds_.user_id.empty()) {
        throw Error("not logged in (missing serviceToken/userId)");
    }

    const std::string host = cloud_api_host(creds_.country);
    const std::string url = "https://" + host + "/app" + path;

    const std::string nonce = detail::gen_nonce();
    const std::string signed_n = detail::signed_nonce(creds_.ssecurity, nonce);

    // RC4-encrypt every param value (including rc4_hash__ itself, matching the
    // app's wrf.java loop and micloud), then sign over the encrypted map.
    std::map<std::string, std::string> plain = params;
    std::map<std::string, std::string> enc;
    for (const auto& [k, v] : plain) {
        enc[k] = detail::rc4_encrypt_param(signed_n, v);
    }
    enc["rc4_hash__"] =
        detail::rc4_encrypt_param(signed_n, detail::enc_signature(url, method, signed_n, plain));
    enc["signature"] = detail::enc_signature(url, method, signed_n, enc);
    enc["ssecurity"] = creds_.ssecurity;
    enc["_nonce"] = nonce;

    std::map<std::string, std::string> headers{
        {"MIOT-ENCRYPT-ALGORITHM", "ENCRYPT-RC4"},
        {"Accept-Encoding", "identity"},
        {"x-xiaomi-protocal-flag-cli", "PROTOCAL-HTTP2"},
    };

    http_.set_cookie("userId", creds_.user_id);
    http_.set_cookie("yetAnotherServiceToken", creds_.service_token);
    http_.set_cookie("serviceToken", creds_.service_token);

    HttpResponse resp = http_.request(url, method, enc, headers);
    if (resp.status == 403) {
        throw Error("cloud API access denied (service token invalid?)");
    }
    if (resp.status != 200) {
        throw Error("cloud API error: HTTP " + std::to_string(resp.status));
    }

    std::string enc_header;
    auto it = resp.headers.find("miot-content-encoding");
    if (it != resp.headers.end()) enc_header = it->second;
    bytes plain_body = decrypt_response(resp.body, nonce, enc_header);

    std::string text(reinterpret_cast<const char*>(plain_body.data()), plain_body.size());
    if (text.empty()) return json();
    return json::parse(text);
}

std::vector<CloudDevice> CloudClient::device_list() {
    std::vector<CloudDevice> out;
    std::string start_did;

    for (int page = 0; page < 20; ++page) {
        json req = {
            {"getVirtualModel", false},
            {"getHuamiDevices", 0},
            {"limit", 200},
        };
        if (!start_did.empty()) {
            req["start_did"] = start_did;
        }

        json j = call("/v2/home/device_list_page", "POST", {{"data", req.dump()}});
        if (!j.contains("result") || !j["result"].is_object()) break;
        const json& result = j["result"];
        if (result.contains("list") && result["list"].is_array()) {
            for (const auto& item : result["list"]) {
                if (!item.is_object()) continue;
                CloudDevice d;
                d.did = json_str(item, "did");
                d.model = json_str(item, "model");
                d.name = json_str(item, "name");
                d.localip = json_str(item, "localip");
                d.token = json_str(item, "token");
                d.parent_id = json_str(item, "parent_id");
                d.spec_type = json_str(item, "spec_type");
                d.online = json_bool(item, "isOnline", false);
                out.push_back(std::move(d));
            }
        }

        bool has_more = json_bool(result, "has_more", false);
        std::string next_did = json_str(result, "next_start_did");
        if (!has_more || next_did.empty() || next_did == start_did) {
            break;
        }
        start_did = std::move(next_did);
    }
    return out;
}

json CloudClient::device_rpc(const std::string& did, const std::string& method,
                             const json& params) {
    json req = {{"id", 1}, {"method", method}, {"params", params}};
    json j = call("/home/rpc/" + did, "POST", {{"data", req.dump()}});
    return j;
}

json CloudClient::get_properties(const std::string& did,
                                 const std::vector<SpecProperty>& props) {
    json params = json::array();
    for (const auto& p : props) {
        params.push_back({{"did", did}, {"siid", p.siid}, {"piid", p.piid}});
    }
    json j = call("/miotspec/prop/get", "POST", {{"data", json{{"params", params}}.dump()}});
    return j;
}

json CloudClient::set_properties(const std::string& did, const std::vector<SpecValue>& props) {
    json params = json::array();
    for (const auto& p : props) {
        params.push_back(
            {{"did", did}, {"siid", p.siid}, {"piid", p.piid}, {"value", p.value}});
    }
    json j = call("/miotspec/prop/set", "POST", {{"data", json{{"params", params}}.dump()}});
    return j;
}

json CloudClient::action(const std::string& did, std::uint16_t siid, std::uint16_t aiid,
                         const json& in) {
    json params = {{"did", did}, {"siid", siid}, {"aiid", aiid}, {"in", in}};
    json j = call("/miotspec/action", "POST", {{"data", json{{"params", params}}.dump()}});
    return j;
}

}  // namespace miio
