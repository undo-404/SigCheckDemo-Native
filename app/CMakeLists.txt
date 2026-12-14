cmake_minimum_required(VERSION 3.22.1)
project(Beru CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Put the 64 hex chars of your signing certificate here.
# Get it with: apksigner verify --print-certs app.apk
set(SC_CERT_SHA256 "" CACHE STRING "Signing certificate SHA-256, 64 hex chars")

# Produces libBeru.so. In Java: System.loadLibrary("Beru");
add_library(Beru SHARED
        cpp/demo.cpp
        cpp/SignatureChecker.cpp
        cpp/sc_text.cpp
        cpp/sc_platform.cpp
        cpp/sc_sha256.cpp
        cpp/sc_apk.cpp
        cpp/sc_runtime.cpp
        cpp/sc_crypto.cpp
        cpp/sc_antidebug.cpp
        cpp/sc_crash.cpp
        cpp/sc_junk.cpp
        cpp/sc_honeypot.cpp)

# log: the crash report calls __android_log_print.
target_link_libraries(Beru PRIVATE log)
target_include_directories(Beru PRIVATE cpp)
target_compile_options(Beru PRIVATE -O2 -g0 -fvisibility=hidden -fvisibility-inlines-hidden
        -fno-exceptions -fno-rtti -ffunction-sections -fdata-sections
        -fstack-protector-strong -fno-plt)
target_compile_definitions(Beru PRIVATE
        SC_EXPECTED_CERT_SHA256_HEX="${SC_CERT_SHA256}")
# The C++ runtime is the shared libc++_shared.so. Copy it from the NDK sysroot
# into jniLibs for every ABI, or the app fails at start.
target_link_options(Beru PRIVATE -Wl,--gc-sections -Wl,--exclude-libs,ALL
        -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,--build-id=none -Wl,-s
        -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cpp/exports.map)
