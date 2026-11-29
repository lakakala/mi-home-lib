#pragma once

#include <stdexcept>
#include <string>

namespace miio {

/// Base class for all library errors.
class Error : public std::runtime_error {
public:
    explicit Error(const std::string& what) : std::runtime_error(what) {}
};

/// Underlying socket / network failure.
class NetworkError : public Error {
public:
    explicit NetworkError(const std::string& what) : Error(what) {}
};

/// No response within the timeout.
class TimeoutError : public Error {
public:
    explicit TimeoutError(const std::string& what) : Error(what) {}
};

/// Operation cancelled by caller.
class CancelledError : public Error {
public:
    explicit CancelledError(const std::string& what) : Error(what) {}
};

/// Malformed packet: bad magic, bad length, checksum mismatch, decrypt failure.
class ProtocolError : public Error {
public:
    explicit ProtocolError(const std::string& what) : Error(what) {}
};

/// The device answered with an error code in the JSON-RPC "error" object.
class DeviceError : public Error {
public:
    DeviceError(int code, const std::string& message)
        : Error("device error " + std::to_string(code) + ": " + message),
          code_(code) {}
    int code() const noexcept { return code_; }

private:
    int code_;
};

}  // namespace miio
