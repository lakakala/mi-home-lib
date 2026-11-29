# miio-cpp

小米智能家庭（米家 App，`com.xiaomi.smarthome`）**云端设备控制**的 C++17 库。

通过对 App 的逆向分析（jadx 反编译 + capstone 反汇编 + micloud 交叉验证，见
[`docs/protocol.md`](docs/protocol.md)），实现了与官方 App 线级兼容的云 API：

- **扫码登录**：`longPolling/loginUrl` 取二维码 → `lp` 长轮询（服务端挂起 5 分钟）→ sts 换 `serviceToken`（凭据可持久化免扫码续用）
- **签名**：ENCRYPT-RC4 方案（nonce / SHA256 signed_nonce / SHA1 rc4_hash__ / RC4 参数加密）
- **设备列表**：`/v2/home/device_list_page`
- **设备控制**：`/home/rpc/<did>` RPC 中继 + miot-spec `get_properties` / `set_properties` / `action`
- **任意端点**：`call(path, method, params)` 直调签名 API

## 构建

### Linux / macOS

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/miio_tests     # 单元测试（签名与 micloud 逐字节比对 + C ABI）
```

### Windows (MSVC + vcpkg OpenSSL)

```powershell
cmake -B build-win -G "Visual Studio 18 2026" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static-md `
  -DMIIO_BUILD_C_API=ON
cmake --build build-win --config Release
.\build-win\Release\miio_tests.exe
```

开启 `MIIO_BUILD_C_API=ON`（默认开启）时会额外构建跨语言 C ABI 动态库 `miio_c.dll` / `libmiio_c.so`（头文件 [`include/miio/miio_c.h`](include/miio/miio_c.h)），供 C# / Rust / Python 等语言通过 FFI/P/Invoke 直接调用。使用 `x64-windows-static-md` 三元组可将 OpenSSL 静态内嵌至单文件 `miio_c.dll`。

依赖：C++17、OpenSSL（TLS）。nlohmann/json、qrcodegen 已 vendored，
其余密码原语（MD5/SHA1/SHA256/RC4/base64）自实现。

> 本机（无 sudo）需指定 brew OpenSSL：`cmake -B build -DCMAKE_PREFIX_PATH=/home/linuxbrew/.linuxbrew`

## API

```cpp
#include <miio/miio.h>

// ---- 扫码登录（唯一登录方式）----
miio::QrLogin login = miio::QrLogin::begin();   // 取新二维码会话
render_qr(login.qr_content());                  // 渲染成二维码（示例内置终端渲染）

while (true) {
    auto st = login.poll();                     // 阻塞轮询（服务端最多挂 5 分钟）
    if (st == miio::QrLoginStatus::Confirmed) break;
    if (st == miio::QrLoginStatus::Expired) { login = miio::QrLogin::begin(); continue; }
    if (st == miio::QrLoginStatus::Waiting)  continue;
    throw ...;                                   // Error
}

miio::CloudClient client = std::move(login).to_client();

// ---- 凭据持久化 → 下次免扫码 ----
miio::Credentials creds = client.credentials(); // userId/ssecurity/serviceToken 存起来
auto client2 = miio::CloudClient::from_credentials(creds);

// ---- 设备控制 ----
std::vector<miio::CloudDevice> devices = client.device_list();
// CloudDevice: did, model, name, localip, token, parent_id, online

miio::json v = client.get_properties("设备did", {{2, 1}});   // miot-spec 读属性
client.set_properties("设备did", {{2, 1, true}});            // miot-spec 写属性（开开关）
client.action("设备did", /*siid*/2, /*aiid*/1, miio::json::array());
miio::json info = client.device_rpc("设备did", "get_prop", {"power"});  // 任意 RPC 中继
miio::json j = client.call("/home/device_list", "POST", {{"data", "{}"}});
```

错误以异常抛出：`Error`（登录/HTTP）、`NetworkError`、`ProtocolError`（响应解密失败）。

## 示例

```sh
./build/miio_cloud_list                    # 终端显示二维码 → 米家 App 扫码 → 列出设备
./build/miio_cloud_control get <did> 2 1   # 读属性
./build/miio_cloud_control set <did> 2 1 true
./build/miio_cloud_control rpc <did> get_prop '["power"]'
```

## 目录结构

```
include/miio/
  cloud.h         CloudClient / CloudDevice / Credentials —— 主 API
  cloud_sign.h    detail:: 签名原语（nonce/signed_nonce/rc4_hash__/RC4）
  http.h          OpenSSL HTTPS 客户端（cookie/重定向/chunked）
  hashes.h base64.h rc4.h md5.h types.h   密码原语
src/              实现
tests/            单元测试；cloud_vectors 由 micloud 生成（gen_cloud_vectors.py）
examples/         cloud_list / cloud_control
```

## 已知边界

- 只覆盖 CN（`api.io.mi.com`）与按国家前缀的海外主机；`appgateway` 新通道、场景/自动化未实现
- 未实现二维码登录/两步验证（密码登录失败时需在 App 完成验证后重试）
- GZIP 响应未解码（请求固定发 `Accept-Encoding: identity`，服务端据此不压缩）
- LAN 直连协议（miio UDP）源码保留在仓库，`-DMIIO_BUILD_LAN=ON` 可选编译
