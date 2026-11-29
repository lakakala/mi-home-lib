#ifndef MIIO_MIIO_C_H
#define MIIO_MIIO_C_H

#include <stdint.h>

#if defined(_WIN32)
  #if defined(MIIO_C_BUILDING_DLL)
    #define MIIO_C_API __declspec(dllexport)
  #elif defined(MIIO_C_STATIC)
    #define MIIO_C_API
  #else
    #define MIIO_C_API __declspec(dllimport)
  #endif
#else
  #define MIIO_C_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct miio_qr_login miio_qr_login_t;
typedef struct miio_cloud_client miio_cloud_client_t;

typedef enum miio_status {
    MIIO_OK = 0,
    MIIO_ERR_INVALID_ARG = -1,
    MIIO_ERR_NETWORK = -2,
    MIIO_ERR_TIMEOUT = -3,
    MIIO_ERR_PROTOCOL = -4,
    MIIO_ERR_AUTH = -5,
    MIIO_ERR_DEVICE = -6,
    MIIO_ERR_CANCELLED = -7,
    MIIO_ERR_UNKNOWN = -99
} miio_status_t;

typedef enum miio_qr_status {
    MIIO_QR_CONFIRMED = 0,
    MIIO_QR_WAITING = 1,
    MIIO_QR_EXPIRED = 2,
    MIIO_QR_CANCELLED = 3,
    MIIO_QR_ERROR = -1
} miio_qr_status_t;

/// Return library version string (static lifetime, do not free).
MIIO_C_API const char* miio_c_version(void);

/// Free a UTF-8 string allocated by this library. Safe to call with NULL.
MIIO_C_API void miio_string_free(char* str);

/// Free a byte buffer allocated by this library. Safe to call with NULL.
MIIO_C_API void miio_bytes_free(uint8_t* data);

/// Encode UTF-8 text into a square QR module matrix (size * size bytes, 0=light, 1=dark).
/// Free `*out_modules` via miio_bytes_free().
MIIO_C_API miio_status_t miio_qr_encode_modules(
    const char* text,
    int* out_size,
    uint8_t** out_modules,
    char** out_error);

// ---- QR Login ------------------------------------------------------------

MIIO_C_API miio_status_t miio_qr_login_begin(
    const char* country,
    miio_qr_login_t** out_login,
    char** out_qr_content,
    char** out_login_url,
    char** out_error);

MIIO_C_API miio_status_t miio_qr_login_poll(
    miio_qr_login_t* login,
    int timeout_ms,
    miio_qr_status_t* out_qr_status,
    char** out_error);

MIIO_C_API void miio_qr_login_cancel(miio_qr_login_t* login);

MIIO_C_API miio_status_t miio_qr_login_get_credentials_json(
    const miio_qr_login_t* login,
    char** out_creds_json,
    char** out_error);

MIIO_C_API miio_status_t miio_qr_login_to_client(
    miio_qr_login_t* login,
    miio_cloud_client_t** out_client,
    char** out_error);

MIIO_C_API void miio_qr_login_destroy(miio_qr_login_t* login);

// ---- Cloud Client --------------------------------------------------------

/// Create a CloudClient from credentials JSON:
/// {"user_id":"...","ssecurity":"...","cuser_id":"...","pass_token":"...","service_token":"...","country":"CN"}
MIIO_C_API miio_status_t miio_client_from_credentials_json(
    const char* creds_json,
    miio_cloud_client_t** out_client,
    char** out_error);

/// Fetch cloud device list as a JSON array of objects:
/// [{"did","model","name","localip","token","parent_id","spec_type","online"}, ...]
MIIO_C_API miio_status_t miio_client_device_list_json(
    miio_cloud_client_t* client,
    char** out_devices_json,
    char** out_error);

/// Read miot-spec properties. `props_json` is [{"siid":2,"piid":1}, ...].
MIIO_C_API miio_status_t miio_client_get_properties_json(
    miio_cloud_client_t* client,
    const char* did,
    const char* props_json,
    char** out_result_json,
    char** out_error);

/// Write miot-spec properties. `props_json` is [{"siid":2,"piid":1,"value":true}, ...].
MIIO_C_API miio_status_t miio_client_set_properties_json(
    miio_cloud_client_t* client,
    const char* did,
    const char* props_json,
    char** out_result_json,
    char** out_error);

/// Invoke miot-spec action. `in_json` is a JSON array (e.g. "[]") or NULL.
MIIO_C_API miio_status_t miio_client_action_json(
    miio_cloud_client_t* client,
    const char* did,
    uint16_t siid,
    uint16_t aiid,
    const char* in_json,
    char** out_result_json,
    char** out_error);

/// Relay arbitrary JSON-RPC to device via /home/rpc/<did>.
MIIO_C_API miio_status_t miio_client_device_rpc_json(
    miio_cloud_client_t* client,
    const char* did,
    const char* method,
    const char* params_json,
    char** out_result_json,
    char** out_error);

/// Raw signed API call. `params_json` is a JSON object of string->string (or NULL for empty).
MIIO_C_API miio_status_t miio_client_call_json(
    miio_cloud_client_t* client,
    const char* path,
    const char* method,
    const char* params_json,
    char** out_result_json,
    char** out_error);

MIIO_C_API void miio_client_destroy(miio_cloud_client_t* client);

#ifdef __cplusplus
}
#endif

#endif  // MIIO_MIIO_C_H
