#pragma once

/// miio-cpp: Xiaomi Mi Home cloud control library.
///
/// Cloud control of Mi Home (com.xiaomi.smarthome) devices through
/// api.io.mi.com, wire-compatible with the official app:
///   - QR login (longPolling/loginUrl -> lp poll -> sts serviceToken)
///   - ENCRYPT-RC4 signed requests (nonce/signed_nonce/rc4_hash__/signature)
///   - device list (/v2/home/device_list_page)
///   - device RPC relay (/home/rpc/<did>)
///   - miot-spec get/set/action (/miotspec/prop/get|set, /miotspec/action)
///
/// See docs/protocol.md for the full protocol write-up.

#include "miio/base64.h"
#include "miio/cloud.h"
#include "miio/cloud_sign.h"
#include "miio/errors.h"
#include "miio/hashes.h"
#include "miio/http.h"
#include "miio/json.h"
#include "miio/md5.h"
#include "miio/rc4.h"
#include "miio/types.h"

#ifdef MIIO_HAVE_LAN
#include "miio/crypto.h"
#include "miio/discovery.h"
#include "miio/miot.h"
#include "miio/packet.h"
#include "miio/protocol.h"
#include "miio/rpc.h"
#include "miio/transport.h"
#endif
