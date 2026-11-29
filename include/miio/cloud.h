#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "miio/http.h"
#include "miio/json.h"

namespace miio {

/// Country/region selector for the API host: CN -> api.io.mi.com,
/// otherwise <country>.api.io.mi.com.
inline std::string cloud_api_host(const std::string& country) {
    if (country == "cn" || country == "CN" || country.empty()) return "api.io.mi.com";
    return country + ".api.io.mi.com";
}

/// Login credentials; persist these to skip the QR login next time.
struct Credentials {
    std::string user_id;
    std::string ssecurity;     // base64
    std::string cuser_id;
    std::string pass_token;
    std::string service_token; // cookie from sts.api.io.mi.com
    std::string country = "CN";
};

/// Device entry from the cloud device list.
struct CloudDevice {
    std::string did;
    std::string model;
    std::string name;
    std::string localip;
    std::string token;       // LAN token (hex), still returned by the cloud
    std::string parent_id;   // gateway did for sub-devices
    std::string spec_type;   // miot-spec URN (e.g. urn:miot-spec-v2:device:light:...)
    bool online = false;
};

/// A (service, property) pair in the miot-spec model.
struct SpecProperty {
    std::uint16_t siid;
    std::uint16_t piid;
};

/// A property value for set_properties.
struct SpecValue {
    std::uint16_t siid;
    std::uint16_t piid;
    json value;
};

class CloudClient;

/// Result of a QR login poll.
enum class QrLoginStatus {
    /// Scanned and confirmed; credentials() is valid.
    Confirmed,
    /// Still waiting (long poll interrupted before the server answered).
    /// Call poll() again.
    Waiting,
    /// The QR code expired or was cancelled; call QrLogin::begin() again.
    Expired,
    /// Cancelled locally via cancel().
    Cancelled,
    /// Network or protocol error (message in the thrown exception's what()).
    Error,
};

/// QR code login session, matching the app's flow
/// (com/xiaomi/accountsdk XMPassport.getQRLoginUrl / loginByLongPolling):
///
///   1. GET account.xiaomi.com/longPolling/loginUrl?sid=xiaomiio
///      -> {loginUrl, qr, lp, timeout:300}
///   2. GET <lp> blocks server-side until the phone scans + confirms
///      -> {userId, passToken, cUserId, ssecurity, location, ...}
///   3. GET <location> (sts) -> serviceToken cookie
///
/// The caller renders qr_content() as a QR code (e.g. with qrcodegen) and
/// polls until Confirmed.
class QrLogin {
public:
    /// Fetch a fresh QR login session. @throws Error on network failure.
    static QrLogin begin(const std::string& country = "CN");

    /// QR code content — the URL to render as a QR image.
    const std::string& qr_content() const { return qr_; }
    /// URL the phone opens after scanning (informational).
    const std::string& login_url() const { return login_url_; }

    /// Block until confirmed / expired / cancelled / timeout. The server holds the poll
    /// up to 300 s; pass a shorter timeout only to yield to the caller
    /// (note: aborting a poll early may invalidate the QR server-side).
    QrLoginStatus poll(int timeout_ms = 300000);

    /// Cancel an in-progress poll() from another thread (thread-safe).
    void cancel();

    /// Valid after Confirmed.
    const Credentials& credentials() const { return creds_; }

    /// Build a ready-to-use CloudClient from a confirmed session.
    CloudClient to_client() const&;
    CloudClient to_client() &&;

private:
    QrLogin() = default;

    std::string lp_;
    std::string qr_;
    std::string login_url_;
    Credentials creds_;
    HttpClient http_;
    std::shared_ptr<std::atomic<bool>> cancel_ = std::make_shared<std::atomic<bool>>(false);
};

/// Xiaomi cloud (api.io.mi.com) client — device control.
///
/// Implements the app's ENCRYPT-RC4 request scheme:
///   nonce        = base64(8 random bytes + minutes-since-epoch, BE)
///   signed_nonce = base64(SHA256(b64dec(ssecurity) || b64dec(nonce)))
///   rc4_hash__   = base64(SHA1(METHOD & path & k=v... & signed_nonce))
///   every param value RC4-encrypted (keystream burn 1024)
///   signature    = rc4_hash over the encrypted params
///
/// Obtain a client via QrLogin (QR scan) or from persisted credentials.
class CloudClient {
public:
    /// Restore a session from persisted credentials (from a previous QrLogin).
    static CloudClient from_credentials(const Credentials& creds);

    CloudClient(CloudClient&&) noexcept = default;
    CloudClient& operator=(CloudClient&&) noexcept = default;
    CloudClient(const CloudClient&) = delete;
    CloudClient& operator=(const CloudClient&) = delete;
    ~CloudClient();

    const Credentials& credentials() const { return creds_; }

    /// List all devices in the account (POST /v2/home/device_list_page).
    std::vector<CloudDevice> device_list();

    /// Send an arbitrary JSON-RPC to a device via the cloud (POST /home/rpc/<did>).
    /// The cloud relays the call to the device and returns its response.
    json device_rpc(const std::string& did, const std::string& method, const json& params);

    /// miot-spec: read properties (POST /miotspec/prop/get).
    json get_properties(const std::string& did, const std::vector<SpecProperty>& props);

    /// miot-spec: write properties (POST /miotspec/prop/set).
    json set_properties(const std::string& did, const std::vector<SpecValue>& props);

    /// miot-spec: invoke an action (POST /miotspec/action).
    json action(const std::string& did, std::uint16_t siid, std::uint16_t aiid,
                const json& in);

    /// Raw signed API call: path e.g. "/home/device_list", params e.g. {{"data", "{}"}}.
    /// Returns the decrypted response JSON.
    json call(const std::string& path, const std::string& method,
              const std::map<std::string, std::string>& params);

private:
    CloudClient();
    void init_session_state();
    friend class QrLogin;

    /// Decrypt an ENCRYPT-RC4 response body (base64 + RC4, optional GZIP).
    bytes decrypt_response(const bytes& body, const std::string& nonce,
                           const std::string& content_encoding) const;

    Credentials creds_;
    HttpClient http_;
};

}  // namespace miio
