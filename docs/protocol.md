# 小米智能家庭 App（com.xiaomi.smarthome）内部协议分析

> 逆向对象：`com.xiaomi.smarthome.apk`（米家 App，240MB，13 个 dex，arm64-v8a 原生库）
> 方法：静态分析（jadx 反编译 Java 层 + capstone 反汇编原生库），并与开源实现 python-miio 交叉验证。
> 本文档仅描述协议行为；C++ 库从协议理解独立实现（clean-room）。

## 1. 总体架构

App 与设备的通信有三条主要通道：

| 通道 | 传输 | 用途 | 本库范围 |
|---|---|---|---|
| **miio LAN 协议** | UDP 54321，AES-128-CBC | 局域网直控 WiFi 设备（RPC） | ✅ 核心 |
| miot-spec RPC 层 | 承载于 miio | get/set_properties、action 语义 | ✅ 核心 |
| 小米云 API | HTTPS | 登录、设备列表、云端下发、token 获取 | 部分文档化 |
| 中枢网关协议 | UDP（libcentralclient.so） | 米家中枢（Mesh/BLE/PLC 子设备） | 仅文档化 |

关键代码位置（jadx 输出 `analysis/jadx_out/sources/`）：

- `com/xiaomi/miio/OooO00o.java` — miio UDP RPC 协议实现（含握手、发现、组播）
- `com/xiaomi/miio/JNIBridge.java` — 原生加密桥（`libmiio.so`）
- `com/xiaomi/miio/MiioLocalErrorCode.java` — 本地错误码
- `com/xiaomi/miot/localcontrolsdk/LocalControl.java` — 新版本地控制 SDK（`liblocalcontrol.so`）
- `com/xiaomi/smarthome/localcontrol/common/otu/OooO00o.java` — RPC JSON 组装与调用

## 2. 包格式（wire format）

大端序。包头 32 字节（来自 `libmiio.so` 中 `_Z13init_msg_headPcmjPKct` / `_Z14parse_msg_headPKcRtRmRjPc` 反汇编，及 `OooO00o.java:882 OooOO0()`）：

```
offset  size  field
0       2     magic    = 0x2131
2       2     length   = 32 + len(payload)      (不含头，含校验和前 16 字节即"头部主体")
4       8     device id (did)，大端
12      4     stamp（设备时间戳，大端）
16      16    checksum = MD5(header[0:16] || token || payload密文)
32      n     payload = AES-128-CBC 密文（JSON）
```

注意：**新版包头 did 为 8 字节**（偏移 4..12，与 python-miio 的 4 字节 did+4 字节 unknown 布局兼容：did≤0xFFFFFFFF 时两者一致）。stamp 在偏移 12..16。校验和计算时头中校验和字段置 0，并把 token 填在 [16..32] 位置参与 MD5，最后写回摘要（`libmiio.so` 0x4590 区域确认）。

## 3. 加密

（`libmiio.so`：`JNIBridge_encrypt/decrypt` → 内部 `_Z7encryptRKmPKcjS2_iPci` / `_Z7decryptPciPKcS_i`；与 python-miio `protocol.py` 一致）

```
token     = 16 字节设备令牌（App 本地库/二维码/发现响应获取）
key       = MD5(token)
iv        = MD5(key || token)
payload   = AES-128-CBC(PKCS7(JSON), key, iv)
checksum  = MD5(header[0:16] || token || ciphertext)
```

- 握手 hello 请求：`JNIBridge.hencrypt(new MiioMsg(-1, -1, "ffffffff"×4, null))`
  → 32 字节头（magic/length/did=0xFFFFFFFF/stamp=0xFFFFFFFF）+ token 为 32 字节 0xFF 的加密（无 payload）。
  等同 python-miio 的 `21310020ffffffff...`（32 字节全量）。
- 设备回 hello 响应，`JNIBridge.hdecrypt()` 解析出 **device stamp**（设备要求 RPC 带较新的 stamp，否则拒绝）。
- App 侧 stamp 缓存：`_m_j/eu9.java` — 缓存 6 秒有效（`device_stamp + elapsed`）。

## 4. RPC 流程（同步请求/响应）

`OooO00o.java:92 OooO00o(int, long, b00, String ip, String body, String token)`：

1. 若该 did 无有效 stamp → 发送 hello（`hencrypt`），3 次重试，从响应取 stamp（`hdecrypt(sb).stamp`）。
2. 构造请求 JSON：`{"id": <随机abs int>, "method": ..., "params": ...}`。
3. `JNIBridge.encrypt(MiioMsg(did, stamp, token, json))` → 完整报文。
4. UDP 单播到 `ip:54321`（`OooO00o.java:1209`），超时 2s，重试 3 次。
5. 响应 `JNIBridge.decrypt(pkt, token)` → JSON，匹配 `id`（5s 过期，`OooOO0o()`）。

错误码（`MiioLocalErrorCode`）：0=SUCCESS，-1=PERMISSION_DENIED，-3=TIMEOUT，-4=EXCEPTION，-5=DEVICE_EXCEPTION，-9=UNKNOWN。失败时回调 `{"result":[{"code":-9999}]}`。

## 5. 设备发现

### 5.1 广播 hello（python-miio 同款，标准通道）

向 `255.255.255.255:54321`（或指定 IP 单播）发送 32 字节 hello（0x2131 0x0020 0xFFFFFFFF×3 头 + 校验和 0xFF×16 的等价形式），设备回：
`32 字节头（did 在 [4..12]、stamp 在 [12..16]）+ JSON payload`，payload 形如：

```json
{"params": {"model": "chuangmi.plug.m3", "mac": "AA:BB:...", "token": "..."}}
```

解析见 `OooO00o.java:941 OooOOOo()`：length=BE16([2])-32，did=BE64([4..12])，stamp=BE32([12..16])，JSON 在 [32..]。未绑定（重置）设备在 JSON 里直接带 token；已绑定设备需从别处获取 token。

### 5.2 App 专用组播通道（one-shot discovery / 解绑）

`OooO00o.java:905 OooOOO()` + `OooOOOO()`：向组播组 `224.{127+(hex%124)}.{i}.{byte}` **端口 5007** 逐字节发送 4 字节载荷 `"miio"`——把待发内容（如设备 MAC）的每个字节编码进组播地址。用于局域网内定位/解绑设备（`LocalControl.nativeOneShotDiscovery(did, token, needUnbind)`）。库暂不实现（除非需要解绑功能）。

## 6. miot-spec RPC 层

新版设备用 miot-spec（siid/piid 服务/属性模型）。`com/xiaomi/smarthome/localcontrol/common/otu/OooO00o.java:146` 组装：

```json
{"id": 123, "method": "get_properties", "params": [{"did": "<did>", "siid": 2, "piid": 1}, ...]}
{"id": 124, "method": "set_properties", "params": [{"did": "<did>", "siid": 2, "piid": 1, "value": true}]}
{"id": 125, "method": "action",        "params": {"did": "<did>", "siid": 2, "aiid": 1, "in": [...]}}
```

响应：`{"id": 123, "result": [{"did":..,"siid":2,"piid":1,"code":0,"value":..}, ...]}` 或 `{"id":..,"error":{"code":..,"message":..}}`。老式方法（`miIO.info`、`props`、`get_prop` 等）同样经 `{"id","method","params"}` 直传。

设备型号库：`assets/device_config/plugin_config_*.json`（17MB，含 model→名称/插件 URL）。

## 7. 云端控制 API（本库主目标）

逆向来源：`_m_j/wrf.java`（请求签名 + 响应解密）、`_m_j/g7c.java`（RC4，密钥流预热 1024 字节）、`_m_j/nfa.java:1021`（SHA-256）、`_m_j/fgb.java`（/home/rpc）、`_m_j/rw9.java`（/miotspec/prop/get）、`_m_j/r8.java`（/v2/home/device_list_page）、`com/xiaomi/accountsdk`（登录）。与开源参考实现 micloud（Squishykid）逐字节交叉验证。

### 7.1 扫码登录（QR login，本库唯一登录方式）

来源：`com/xiaomi/accountsdk/account/XMPassport.java` 的 `getQRLoginUrl`（:713）与
`loginByLongPolling`（:1029）+ `LoginQRActivity.java`。实测抓包确认。

1. **取二维码**：`GET https://account.xiaomi.com/longPolling/loginUrl?sid=xiaomiio`
   （响应以 `&&&START&&&` 包裹）→ `{code:0, loginUrl, qr, lp, timeout:300}`
   - `qr` —— 二维码内容 URL：`https://account.xiaomi.com/pass/qr/login?ticket=lp_<id>&...`
   - `lp` —— 长轮询 URL：`https://c3.lp.account.xiaomi.com/lp/s?k=lp_<id>`
   - `loginUrl` —— 手机扫码后打开的页面（`c3.account.xiaomi.com/longPolling/login?ticket=...`）
2. **长轮询**：`GET <lp>`（App 超时 `TIMEOUT_LONG_POLLING=300000`，5 分钟）。服务端挂起直至手机扫码确认，
   成功响应 JSON 含 `userId / passToken / cUserId / ssecurity / psecurity / location`（body 为主，header 兜底，
   `processLoginContent` :2291 / `parseLoginResult` :1117）；二维码过期/取消时返回非 0 code。
3. **换 serviceToken**：`GET <location>`（`sts.api.io.mi.com/sts?...`）→ Set-Cookie 得 **serviceToken**。

凭据持久化：`userId + ssecurity + serviceToken` 即可续用（免扫码）。

### 7.2 ENCRYPT-RC4 请求签名（所有 API 调用）

API 主机：CN → `api.io.mi.com`，海外 → `<country>.api.io.mi.com`；路径前缀 `/app`。

```
nonce          = base64( rand(8B) || (uint32)(time/60) BE 4B )
signed_nonce   = base64( SHA256( b64dec(ssecurity) || b64dec(nonce) ) )     # 32 字节 RC4 密钥
rc4_hash__     = base64( SHA1( UPPER(method) & path(去/app前缀) & k=v…(排序) & signed_nonce ) )
每个参数值      = base64( RC4[signed_nonce, 预热丢弃1024B]( utf8(值) ) )      # 含 rc4_hash__ 本身
signature      = rc4_hash 算法作用于「已加密的参数表」
再附 ssecurity=<原始> 与 _nonce=<nonce>
```

请求头：`MIOT-ENCRYPT-ALGORITHM: ENCRYPT-RC4`、`Accept-Encoding: identity`、`x-xiaomi-protocal-flag-cli: PROTOCAL-HTTP2`；Cookie：`userId`、`serviceToken`、`yetAnotherServiceToken`、`sdkVersion`、`channel=MI_APP_STORE` 等。

响应：body 为 base64(RC4[signed_nonce(同 nonce), 预热1024])，若头 `MIOT-CONTENT-ENCODING: GZIP` 再 gunzip（App 发送 identity 时服务端不回 GZIP）。

### 7.3 设备控制端点

| 用途 | 端点 | data 参数 |
|---|---|---|
| 设备列表 | `POST /v2/home/device_list_page` | `{"dids":[]}` → `result.list[]`（did/model/name/localip/token/isOnline） |
| 任意 RPC 中继 | `POST /home/rpc/<did>` | `{"id":1,"method":"...","params":...}`（设备经云端长连接接收并回包） |
| miot 读属性 | `POST /miotspec/prop/get` | `{"params":[{"did","siid","piid"},...]}` |
| miot 写属性 | `POST /miotspec/prop/set` | `{"params":[{"did","siid","piid","value"},...]}` |
| miot 动作 | `POST /miotspec/action` | `{"params":{"did","siid","aiid","in":[...]}}` |

（`/home/rpcv2/<did>`、`/v2/miotspec/action` 为新版变体；App 还经 `/appgateway/...` 访问场景/自动化等，未覆盖。）

## 8. 其他发现（供后续扩展）

- **中枢网关**：`com.xiaomi.miot.centralclientsdk.CentralClient` → `libcentral_client_interface.so` / `libcentralclient.so`（内含静态 OpenSSL）。导出 `central_primary_client_init`、`central_proxy_*`（call_api/register_api/send_broadcast）——中枢 Mesh 网关的 RPC 转发协议，独立于 miio。
- **BLE**：`libblecipher.so`（`BLECipher.nativeEncrypt/nativeMixA/nativeMixB`），MiBeacon 加密。
- **libEncryptorP.so**（84KB，仅导出 JNI_OnLoad）— 疑似加固的 AES 实现，功能等同 libmiio.so 的 AES 部分。
- **libA3AEECD8.so / assets/A3AEECD8.dex** — 加壳/加固组件（A64HookFunction 等 inline-hook 特征）。

## 9. 与 python-miio 的差异点

## 8. 与 python-miio 的差异点

| 项目 | 本 App（新版） | python-miio |
|---|---|---|
| 包头 did | 8 字节 @4 | 4 字节 @4 + unknown @8 |
| hello 请求 | hencrypt(MiioMsg(-1,-1,0xFF×32,null)) | 32 字节固定十六进制串 |
| 发现 | 广播 54321 + 组播 5007（逐字节） | 仅广播 54321 |
| RPC 层 | miot-spec（siid/piid） | 同款（miot 模块） |
| 原生实现 | libmiio.so / liblocalcontrol.so | 纯 Python |

协议语义完全兼容，本库与 python-miio 可互操作。
