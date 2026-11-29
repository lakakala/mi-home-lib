cmake_minimum_required(VERSION 3.16)
project(miio-cpp VERSION 0.3.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release)
endif()

string(COMPARE EQUAL "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}" MIIO_IS_TOP_LEVEL)

option(MIIO_BUILD_C_API "Build C ABI shared library (miio_c)" ON)
option(MIIO_BUILD_TESTS "Build tests" ${MIIO_IS_TOP_LEVEL})
option(MIIO_BUILD_EXAMPLES "Build examples" ${MIIO_IS_TOP_LEVEL})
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

if(MSVC)
    target_compile_options(miio PRIVATE /W4 /utf-8)
    target_compile_definitions(miio PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(miio PRIVATE -Wall -Wextra)
endif()

# TLS via OpenSSL (vcpkg on Windows, system/linuxbrew on Unix)
find_package(OpenSSL REQUIRED)
target_link_libraries(miio PUBLIC OpenSSL::SSL OpenSSL::Crypto)

if(WIN32)
    target_link_libraries(miio PUBLIC ws2_32 crypt32)
endif()

find_package(Threads REQUIRED)
target_link_libraries(miio PUBLIC Threads::Threads)

# ---- C ABI shared library -------------------------------------------------
if(MIIO_BUILD_C_API)
    add_library(miio_c SHARED
        src/miio_c.cpp
        third_party/qrcodegen/qrcodegen.cpp
    )
    add_library(miio::miio_c ALIAS miio_c)
    target_link_libraries(miio_c PRIVATE miio::miio)
    target_include_directories(miio_c
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party/qrcodegen
    )
    target_compile_definitions(miio_c PRIVATE MIIO_C_BUILDING_DLL)
    if(MSVC)
        target_compile_options(miio_c PRIVATE /W4 /utf-8)
        target_compile_definitions(miio_c PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(miio_c PRIVATE -Wall -Wextra -fvisibility=hidden)
    endif()
endif()

include(GNUInstallDirs)
install(DIRECTORY include/miio DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(TARGETS miio DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(MIIO_BUILD_C_API)
    install(TARGETS miio_c
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
endif()

# ---- tests ----------------------------------------------------------------
if(MIIO_BUILD_TESTS)
    enable_testing()
    add_executable(miio_tests tests/test_main.cpp)
    target_link_libraries(miio_tests PRIVATE miio::miio)
    target_include_directories(miio_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    if(MIIO_BUILD_C_API)
        target_link_libraries(miio_tests PRIVATE miio::miio_c)
        target_compile_definitions(miio_tests PRIVATE MIIO_HAVE_C_API=1)
        if(WIN32)
            add_custom_command(TARGET miio_tests POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    $<TARGET_FILE:miio_c>
                    $<TARGET_FILE_DIR:miio_tests>
            )
        endif()
    endif()
    if(MSVC)
        target_compile_options(miio_tests PRIVATE /W4 /utf-8)
        target_compile_definitions(miio_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME miio_tests COMMAND miio_tests)
endif()

# ---- examples -------------------------------------------------------------
if(MIIO_BUILD_EXAMPLES)
    add_executable(miio_cloud_list examples/cloud_list.cpp third_party/qrcodegen/qrcodegen.cpp)
    target_link_libraries(miio_cloud_list PRIVATE miio::miio)
    target_include_directories(miio_cloud_list PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/qrcodegen)
    if(MSVC)
        target_compile_options(miio_cloud_list PRIVATE /W4 /utf-8)
    endif()

    add_executable(miio_cloud_control examples/cloud_control.cpp third_party/qrcodegen/qrcodegen.cpp)
    target_link_libraries(miio_cloud_control PRIVATE miio::miio)
    target_include_directories(miio_cloud_control PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/qrcodegen)
    if(MSVC)
        target_compile_options(miio_cloud_control PRIVATE /W4 /utf-8)
    endif()

    if(MIIO_BUILD_LAN)
        add_executable(miio_discover examples/discover.cpp)
        target_link_libraries(miio_discover PRIVATE miio::miio)
        add_executable(miio_info examples/info.cpp)
        target_link_libraries(miio_info PRIVATE miio::miio)
        add_executable(miio_control examples/control.cpp)
        target_link_libraries(miio_control PRIVATE miio::miio)
    endif()
endif()
