// Shared QR-login helper for the example programs: renders the QR code in
// the terminal (via vendored qrcodegen) and blocks until the user confirms
// on their phone.
#pragma once

#include <cstdio>
#include <string>

#include "miio/miio.h"
#include "qrcodegen/qrcodegen.hpp"

namespace {

/// Print the given text as a QR code using half-block glyphs.
/// Each output line covers two QR rows ('█' full, '▀' top, '▄' bottom),
/// so modules stay square and the art is ~half the width of "██" rendering
/// (no line wrapping in an 80-column terminal).
void print_qr(const std::string& text) {
    const qrcodegen::QrCode qr =
        qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::LOW);
    const int size = qr.getSize();  // includes the border
    const auto module = [&](int x, int y) {
        return x >= 0 && x < size && y >= 0 && y < size && qr.getModule(x, y);
    };
    const int quiet = 2;  // quiet zone around the QR
    for (int y = -quiet; y < size + quiet; y += 2) {
        std::string line;
        for (int x = -quiet; x < size + quiet; ++x) {
            const bool top = module(x, y);
            const bool bottom = module(x, y + 1);
            if (top && bottom) line += "█";
            else if (top) line += "▀";
            else if (bottom) line += "▄";
            else line += " ";
        }
        std::printf("%s\n", line.c_str());
    }
}

/// Full QR login flow: fetch a QR, print it, poll until confirmed.
/// Returns a ready-to-use CloudClient.
miio::CloudClient qr_login_flow(const std::string& country = "CN") {
    miio::QrLogin login = miio::QrLogin::begin(country);

    int qr_number = 1;
    while (true) {
        std::printf("【二维码 #%d】请用手机米家 App 扫码登录（我的 > 右上角扫码），5 分钟内有效：\n\n",
                    qr_number);
        print_qr(login.qr_content());
        std::printf("\n(若图形显示异常，可用此链接在手机浏览器打开后唤起米家：%s)\n",
                    login.qr_content().c_str());
        std::printf("等待扫码确认（最长 5 分钟）...\n");
        std::fflush(stdout);

        const miio::QrLoginStatus status = login.poll();
        switch (status) {
            case miio::QrLoginStatus::Confirmed:
                std::printf("扫码登录成功，userId=%s\n",
                            login.credentials().user_id.c_str());
                std::printf("ssecurity=%s\n", login.credentials().ssecurity.c_str());
                std::printf("serviceToken=%s\n", login.credentials().service_token.c_str());
                return std::move(login).to_client();
            case miio::QrLoginStatus::Waiting:
                continue;  // poll interrupted early; keep waiting
            case miio::QrLoginStatus::Expired:
                std::printf("二维码已过期/取消，重新获取...\n");
                login = miio::QrLogin::begin(country);
                ++qr_number;
                continue;
            case miio::QrLoginStatus::Cancelled:
                throw miio::CancelledError("QR login cancelled");
            case miio::QrLoginStatus::Error:
                throw miio::Error("QR login poll failed");
        }
    }
}

}  // namespace
