cmake_minimum_required(VERSION 3.16)
project(miio-cpp VERSION 0.2.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(MIIO_BUILD_TESTS "Build tests" ON)
option(MIIO_BUILD_EXAMPLES "Build examples" ON)
option(MIIO_BUILD_LAN "Build the LAN (miio UDP) protocol modules" OFF)

# ---- cloud library (primary) ---------------------------------------------
set(MIIO_SOURCES
    src/base64.cpp
    src/cloud.cpp
    src/cloud_sign.cpp
    src/hashes.cpp
    src/http.cpp
    src/md5.cpp
    src/rc4.cpp
    src/types.cpp
)

if(MIIO_BUILD_LAN)
    list(APPEND MIIO_SOURCES
        src/crypto.cpp
        src/discovery.cpp
        src/miot.cpp
        src/packet.cpp
        src/protocol.cpp
        src/rpc.cpp
        src/transport.cpp
        third_party/tiny-AES/aes.c
    )
    add_compile_definitions(MIIO_HAVE_LAN=1)
endif()

add_library(miio ${MIIO_SOURCES})
add_library(miio::miio ALIAS miio)

target_include_directories(miio
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/tiny-AES
)
if(MIIO_BUILD_LAN)
    target_compile_definitions(miio PRIVATE AES128=1)
endif()
target_compile_options(miio PRIVATE -Wall -Wextra)

# TLS via OpenSSL (linuxbrew prefix on this machine, system default elsewhere)
find_package(OpenSSL REQUIRED)
target_link_libraries(miio PUBLIC OpenSSL::SSL OpenSSL::Crypto)

find_package(Threads REQUIRED)
target_link_libraries(miio PUBLIC Threads::Threads)

include(GNUInstallDirs)
install(DIRECTORY include/miio DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(TARGETS miio DESTINATION ${CMAKE_INSTALL_LIBDIR})

# ---- tests ----------------------------------------------------------------
if(MIIO_BUILD_TESTS)
    enable_testing()
    add_executable(miio_tests tests/test_main.cpp)
    target_link_libraries(miio_tests PRIVATE miio::miio)
    target_include_directories(miio_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    add_test(NAME miio_tests COMMAND miio_tests)
endif()

# ---- examples -------------------------------------------------------------
if(MIIO_BUILD_EXAMPLES)
    add_executable(miio_cloud_list examples/cloud_list.cpp third_party/qrcodegen/qrcodegen.cpp)
    target_link_libraries(miio_cloud_list PRIVATE miio::miio)
    target_include_directories(miio_cloud_list PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/qrcodegen)

    add_executable(miio_cloud_control examples/cloud_control.cpp third_party/qrcodegen/qrcodegen.cpp)
    target_link_libraries(miio_cloud_control PRIVATE miio::miio)
    target_include_directories(miio_cloud_control PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/qrcodegen)

    if(MIIO_BUILD_LAN)
        add_executable(miio_discover examples/discover.cpp)
        target_link_libraries(miio_discover PRIVATE miio::miio)
        add_executable(miio_info examples/info.cpp)
        target_link_libraries(miio_info PRIVATE miio::miio)
        add_executable(miio_control examples/control.cpp)
        target_link_libraries(miio_control PRIVATE miio::miio)
    endif()
endif()
