// Unit tests for the miio cloud library.
// Cloud signing expectations come from micloud (tests/gen_cloud_vectors.py).
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>

#include "miio/miio.h"
#include "cloud_vectors.h"

using namespace miio;

static int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                       \
    do {                                                                     \
        auto va = (a);                                                       \
        auto vb = (b);                                                       \
        if (!(va == vb)) {                                                   \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a, #b); \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static const testvec::CloudVector* vec(const char* name) {
    const auto* v = testvec::find_cloud(name);
    CHECK(v != nullptr);
    return v;
}

// ---- primitives ----------------------------------------------------------
static void test_md5() {
    const char* pairs[][2] = {
        {"", "d41d8cd98f00b204e9800998ecf8427e"},
        {"abc", "900150983cd24fb0d6963f7d28e17f72"},
    };
    for (const auto& p : pairs) {
        CHECK_EQ(to_hex(md5(p[0])), p[1]);
    }
}

static void test_base64() {
    const auto* v = vec("base64_hello");
    CHECK_EQ(base64_encode(parse_hex(v->fields.at("data"))), v->fields.at("encoded"));
    CHECK_EQ(to_hex(base64_decode(v->fields.at("encoded"))), v->fields.at("data"));
}

static void test_sha1_sha256() {
    const auto* s1 = vec("sha1_abc");
    CHECK_EQ(to_hex(sha1(s1->fields.at("data"))), s1->fields.at("digest"));
    const auto* s256 = vec("sha256_abc");
    CHECK_EQ(to_hex(sha256(s256->fields.at("data"))), s256->fields.at("digest"));
    const auto* s0 = vec("sha256_empty");
    CHECK_EQ(to_hex(sha256(s0->fields.at("data"))), s0->fields.at("digest"));
}

static void test_rc4() {
    const auto* v = vec("rc4_rfc6229");
    bytes key = parse_hex(v->fields.at("key"));
    Rc4 rc4(key);
    rc4.drop(1536);
    bytes zeros(64, 0);
    rc4.crypt(zeros.data(), zeros.size());
    CHECK_EQ(to_hex(zeros), v->fields.at("keystream"));

    // symmetric round trip
    Rc4 a("secret-key"), b("secret-key");
    bytes msg = {'h', 'e', 'l', 'l', 'o'};
    bytes ct = a.crypt(msg);
    bytes pt = b.crypt(ct);
    CHECK_EQ(to_hex(pt), to_hex(msg));
}

// ---- cloud signing pipeline ----------------------------------------------
static void test_signing() {
    const auto* v = vec("signing");
    const std::string ssecurity = v->fields.at("ssecurity");
    const std::string nonce = v->fields.at("nonce");
    const std::string signed_n = v->fields.at("signed_nonce");
    const std::string url = v->fields.at("url");

    // signed_nonce = base64(sha256(b64dec(ssecurity) || b64dec(nonce)))
    CHECK_EQ(detail::signed_nonce(ssecurity, nonce), signed_n);

    // plain params from the vector's obj field
    auto params_json = json::parse(v->obj_fields.at("params"));
    std::map<std::string, std::string> plain;
    for (auto it = params_json.begin(); it != params_json.end(); ++it) {
        plain[it.key()] = it.value().get<std::string>();
    }

    // rc4_hash__ over plain params
    CHECK_EQ(detail::enc_signature(url, "POST", signed_n, plain),
             v->fields.at("rc4_hash__"));

    // encrypted params + final signature (rc4_hash__ itself is RC4-encrypted
    // on the wire, exactly like the app's wrf.java loop and micloud)
    std::map<std::string, std::string> enc;
    for (const auto& [k, val] : plain) {
        enc[k] = detail::rc4_encrypt_param(signed_n, val);
    }
    enc["rc4_hash__"] = detail::rc4_encrypt_param(
        signed_n, detail::enc_signature(url, "POST", signed_n, plain));
    enc["signature"] = detail::enc_signature(url, "POST", signed_n, enc);
    enc["ssecurity"] = ssecurity;
    enc["_nonce"] = nonce;

    auto want_json = json::parse(v->obj_fields.at("enc_params"));
    CHECK_EQ(enc.size(), want_json.size());
    for (auto it = want_json.begin(); it != want_json.end(); ++it) {
        CHECK_EQ(enc.at(it.key()), it.value().get<std::string>());
    }

    // response decryption round trip
    const auto* rt = vec("rc4_roundtrip");
    bytes cipher = base64_decode(rt->fields.at("cipher_b64"));
    bytes plaintext = detail::rc4_decrypt(signed_n, cipher);
    CHECK_EQ(std::string(plaintext.begin(), plaintext.end()), rt->fields.at("plaintext"));
}

// ---- QR login result parsing ----------------------------------------------
static void test_qr_login_parse() {
    // success response (the shape the long poll returns on confirmation)
    json ok = json::parse(
        R"({"code":0,"userId":"123456","passToken":"PT","cUserId":"c123",)"
        R"("ssecurity":"c3NlY3VyaXR5","location":"https://sts.api.io.mi.com/sts?x=1"})");
    auto creds = detail::parse_qr_login_result(ok);
    CHECK(creds.has_value());
    CHECK_EQ(creds->user_id, "123456");
    CHECK_EQ(creds->ssecurity, "c3NlY3VyaXR5");
    CHECK_EQ(creds->cuser_id, "c123");
    CHECK_EQ(creds->pass_token, "PT");

    // error code -> nullopt
    CHECK(!detail::parse_qr_login_result(
               json::parse(R"({"code":80101,"desc":"expired"})"))
               .has_value());

    // missing fields -> nullopt
    CHECK(!detail::parse_qr_login_result(
               json::parse(R"({"code":0,"userId":"123"})"))
               .has_value());
}

// ---- nonce structure -----------------------------------------------------
static void test_nonce() {
    std::string nonce = detail::gen_nonce();
    bytes n = base64_decode(nonce);
    CHECK_EQ(n.size(), 12u);
    // last 4 bytes encode minutes since epoch
    std::uint32_t minutes = (static_cast<std::uint32_t>(n[8]) << 24) |
                            (static_cast<std::uint32_t>(n[9]) << 16) |
                            (static_cast<std::uint32_t>(n[10]) << 8) | n[11];
    std::uint32_t now_min = static_cast<std::uint32_t>(std::time(nullptr) / 60);
    CHECK(minutes == now_min || minutes + 1 == now_min);
}

// ---- types ---------------------------------------------------------------
static void test_types() {
    CHECK_EQ(to_hex(parse_hex("00a1Ff")), "00a1ff");
    bool threw = false;
    try {
        parse_token("xyz");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
    CHECK_EQ(HttpClient::url_encode("a b&c=d"), "a%20b%26c%3Dd");
}

#ifdef MIIO_HAVE_LAN
#include "vectors.h"

static void test_lan_wire_format() {
    // Byte-for-byte compatibility with python-miio (LAN protocol, optional build)
    const auto* enc = testvec::find("encrypt_basic");
    CHECK(enc != nullptr);
    bytes datagram = encrypt_packet(std::stoull(enc->did),
                                    static_cast<std::uint32_t>(std::stoul(enc->stamp)),
                                    parse_token(enc->token),
                                    bytes(enc->plaintext.begin(), enc->plaintext.end()));
    CHECK_EQ(to_hex(datagram), enc->datagram);

    const auto* dec = testvec::find("decrypt_basic");
    CHECK(dec != nullptr);
    DecryptedPacket p = decrypt_packet(parse_hex(dec->datagram), parse_token(dec->token));
    CHECK_EQ(std::string(p.payload.begin(), p.payload.end()), dec->expected_plaintext);
}
#endif

#ifdef MIIO_HAVE_C_API
#include <cstring>
#include "miio/miio_c.h"

static void test_c_api() {
    const char* ver = miio_c_version();
    CHECK(ver != nullptr && std::strlen(ver) > 0);

    // QR encoding via C ABI
    int qr_size = 0;
    uint8_t* modules = nullptr;
    char* err = nullptr;
    miio_status_t st = miio_qr_encode_modules(
        "https://account.xiaomi.com/pass/qr/login?ticket=test", &qr_size, &modules, &err);
    CHECK_EQ(st, MIIO_OK);
    CHECK(err == nullptr);
    CHECK(qr_size >= 21);
    CHECK(modules != nullptr);
    miio_bytes_free(modules);

    // Empty QR text -> invalid arg
    st = miio_qr_encode_modules("", &qr_size, &modules, &err);
    CHECK_EQ(st, MIIO_ERR_INVALID_ARG);
    CHECK(err != nullptr);
    miio_string_free(err);
    err = nullptr;

    // Invalid credentials JSON -> invalid arg with error message
    miio_cloud_client_t* client = nullptr;
    st = miio_client_from_credentials_json(R"({"user_id":"123"})", &client, &err);
    CHECK_EQ(st, MIIO_ERR_INVALID_ARG);
    CHECK(client == nullptr);
    CHECK(err != nullptr);
    miio_string_free(err);
    err = nullptr;

    // Valid credentials JSON creates and destroys client cleanly
    st = miio_client_from_credentials_json(
        R"({"user_id":"10001","ssecurity":"c3NlY3VyaXR5","service_token":"tok123","country":"CN"})",
        &client, &err);
    CHECK_EQ(st, MIIO_OK);
    CHECK(client != nullptr);
    CHECK(err == nullptr);
    miio_client_destroy(client);
}
#endif

int main() {
    test_md5();
    test_base64();
    test_sha1_sha256();
    test_rc4();
    test_signing();
    test_nonce();
    test_qr_login_parse();
    test_types();
#ifdef MIIO_HAVE_C_API
    test_c_api();
#endif
#ifdef MIIO_HAVE_LAN
    test_lan_wire_format();
#endif

    if (g_failures == 0) {
        std::printf("all tests passed\n");
        return 0;
    }
    std::fprintf(stderr, "%d failure(s)\n", g_failures);
    return 1;
}
