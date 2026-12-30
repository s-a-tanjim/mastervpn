cmake_minimum_required(VERSION 3.24)
project(mastervpn_openvpn_spike LANGUAGES C CXX)
# Windows: the service links the C runtime statically (+crt-static), so the
# adapter DLL and its vcpkg dependencies (x64-windows-static) do too.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(CTest)
include(FetchContent)
option(MVP_OVPN_RUST_TEST "Build the Rust ABI ownership test" ON)
option(MVP_OVPN_FUZZ "Build the Clang/libFuzzer targets" OFF)
option(MVP_OVPN_PHONE "Build the adapter of the phone apps; on a Linux host only for its tests" OFF)
if(ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "iOS")
  set(MVP_OVPN_PHONE ON)
endif()
if(MVP_OVPN_FUZZ AND NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  message(FATAL_ERROR "MVP_OVPN_FUZZ requires Clang with the libFuzzer runtime")
endif()
set(OPENVPN3_SOURCE_DIR "" CACHE PATH "Verified OpenVPN 3.11.9 source; empty downloads the pinned archive")
if(NOT OPENVPN3_SOURCE_DIR)
  FetchContent_Declare(openvpn3
    URL https://codeload.github.com/OpenVPN/openvpn3/tar.gz/268396ca6762d0fbc29f3a5fa619765c3a664fa1
    URL_HASH SHA256=ecf34812eca6f5b87a955e0b545c5d195d77a9808dfc985f0856ee32b1b4ecf6
    DOWNLOAD_EXTRACT_TIMESTAMP FALSE
    SOURCE_SUBDIR mastervpn-no-upstream-targets)
  FetchContent_MakeAvailable(openvpn3)
  set(OPENVPN3_SOURCE_DIR "${openvpn3_SOURCE_DIR}")
endif()
list(APPEND CMAKE_MODULE_PATH "${OPENVPN3_SOURCE_DIR}/cmake")
include(findcoredeps)
include(core_overlay.cmake)

# Core's add_core_dependencies finds OpenSSL through pkg-config, which MSVC
# builds lack; on Windows the same definitions are set here with vcpkg's CMake
# packages (VCPKG_TARGET_TRIPLET x64-windows-static). UNVERIFIED beyond CI.
# Core's Windows headers are compiled in even with an external TUN factory
# (client/cliopt.hpp -> transport/dco.hpp -> tun/win/tunutil.hpp) and include
# tap-windows.h, which is not in the Core checkout. Only its constants are
# used; no TAP driver is involved. Pinned header of tap-windows6 9.27.0
# (MIT-licensed file).
if(WIN32)
  set(tap_windows_dir "${CMAKE_CURRENT_BINARY_DIR}/tap-windows")
  # A download is cut off now and then: ask up to three times. The hash decides.
  foreach(attempt RANGE 1 3)
    file(DOWNLOAD
      "https://raw.githubusercontent.com/OpenVPN/tap-windows6/0cad8664c2a51832df61f2e1853b6da317d1c129/src/tap-windows.h"
      "${tap_windows_dir}/tap-windows.h"
      STATUS tap_windows_download)
    list(GET tap_windows_download 0 tap_windows_failed)
    if(NOT tap_windows_failed)
      break()
    endif()
    execute_process(COMMAND "${CMAKE_COMMAND}" -E sleep 10)
  endforeach()
  file(SHA256 "${tap_windows_dir}/tap-windows.h" tap_windows_hash)
  if(NOT tap_windows_hash STREQUAL "0b9ea5e4b4dc2c2764fde3383440af9a11a1ead3f2a4bbec674be40da384d10e")
    message(FATAL_ERROR "tap-windows.h is not the pinned file (download: ${tap_windows_download}).")
  endif()
endif()

function(add_windows_core_dependencies target)
  target_include_directories(${target} PRIVATE "${OPENVPN3_SOURCE_DIR}" "${tap_windows_dir}")
  target_sources(${target} PRIVATE "${OPENVPN3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
  target_compile_definitions(${target} PRIVATE ASIO_STANDALONE USE_ASIO HAVE_LZ4 USE_OPENSSL
    _WIN32_WINNT=0x0600 _CRT_SECURE_NO_WARNINGS ASIO_DISABLE_LOCAL_SOCKETS)
  find_package(asio REQUIRED)
  find_package(lz4 REQUIRED)
  find_package(OpenSSL REQUIRED)
  target_link_libraries(${target} PRIVATE asio::asio lz4::lz4 OpenSSL::SSL OpenSSL::Crypto
    ws2_32 iphlpapi crypt32 bcrypt advapi32 user32)
  target_compile_options(${target} PRIVATE /bigobj /W3 /wd4200 /wd4146 /utf-8)
endfunction()

# macOS: the same pinned vcpkg packages as Windows (VCPKG_TARGET_TRIPLET
# arm64-osx, static), linked into the adapter dylib, so the dylib needs only
# the system's libraries. UNVERIFIED on a real Mac: see docs/macos.md.
function(add_apple_core_dependencies target)
  target_include_directories(${target} PRIVATE "${OPENVPN3_SOURCE_DIR}")
  target_sources(${target} PRIVATE "${OPENVPN3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
  target_compile_definitions(${target} PRIVATE ASIO_STANDALONE USE_ASIO HAVE_LZ4 USE_OPENSSL)
  find_package(asio REQUIRED)
  find_package(lz4 REQUIRED)
  find_package(OpenSSL REQUIRED)
  target_link_libraries(${target} PRIVATE asio::asio lz4::lz4 OpenSSL::SSL OpenSSL::Crypto
    "-framework CoreFoundation" "-framework IOKit" "-framework CoreServices"
    "-framework SystemConfiguration")
endfunction()

# Phones: the same vcpkg packages, static, for the app's own library
# (packaging/mobile/build-openvpn.sh).
function(add_phone_core_dependencies target)
  target_include_directories(${target} PRIVATE "${OPENVPN3_SOURCE_DIR}")
  target_sources(${target} PRIVATE "${OPENVPN3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
  target_compile_definitions(${target} PRIVATE ASIO_STANDALONE USE_ASIO HAVE_LZ4 USE_OPENSSL)
  find_package(asio REQUIRED)
  find_package(lz4 REQUIRED)
  find_package(OpenSSL REQUIRED)
  target_link_libraries(${target} PRIVATE asio::asio lz4::lz4 OpenSSL::SSL OpenSSL::Crypto)
endfunction()

# Server bytes are parsed here with the controller's rights. ASLR and DEP are the
# linkers' defaults; packaging/binary_hardening.py checks what is shipped.
function(harden target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /guard:cf)
    target_link_options(${target} PRIVATE /guard:cf)
  else()
    target_compile_options(${target} PRIVATE -fstack-protector-strong)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      target_link_options(${target} PRIVATE -Wl,-z,relro,-z,now,-z,noexecstack)
    endif()
  endif()
endfunction()

function(configure_adapter target)
  if(ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "iOS")
    add_phone_core_dependencies(${target})
    set(tun_mode) # Core defines USE_TUN_BUILDER for phones itself.
  elseif(WIN32)
    add_windows_core_dependencies(${target})
    # Core's own Windows TUN configures routes, DNS and WFP itself; the host
    # owns those, so Core gets only a Wintun session (wintun_client.hpp).
    set(tun_mode OPENVPN_EXTERNAL_TUN_FACTORY)
  elseif(APPLE)
    add_apple_core_dependencies(${target})
    # The host lends a configured utun; Core adds and strips its 4-byte
    # family header (tun_prefix) and never configures macOS.
    set(tun_mode USE_TUN_BUILDER)
  else()
    add_core_dependencies(${target})
    set(tun_mode USE_TUN_BUILDER)
  endif()
  if(MVP_OVPN_PHONE)
    target_compile_definitions(${target} PUBLIC MVP_OVPN_PHONE)
  endif()
  use_core_overlay(${target})
  target_include_directories(${target} PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
  # Without LZO, Core drops a compressed frame that arrives under stub framing.
  target_compile_definitions(${target} PRIVATE NO_LZO MVP_OVPN_BUILDING ${tun_mode} OPENVPN_CORE_API_VISIBILITY_HIDDEN)
  harden(${target})
  set_target_properties(${target} PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES)
endfunction()
function(add_adapter target)
  if(MVP_OVPN_PHONE)
    add_library(${target} STATIC adapter.cpp)
  else()
    add_library(${target} SHARED adapter.cpp)
  endif()
  configure_adapter(${target})
endfunction()
add_adapter(mastervpn_openvpn)

# Core's own test certificates.
set(test_certificates "MVP_OVPN_TEST_CERTIFICATES=\"${OPENVPN3_SOURCE_DIR}/test/ssl\"")
if(MVP_OVPN_FUZZ)
  # Compile Core into this target so feedback covers the parser, not just its caller.
  add_executable(openvpn_profile_fuzz fuzz_profile.cpp adapter.cpp)
  configure_adapter(openvpn_profile_fuzz)
  add_executable(openvpn_push_fuzz fuzz_push.cpp)
  configure_adapter(openvpn_push_fuzz)
  add_executable(openvpn_proxy_fuzz fuzz_proxy.cpp)
  configure_adapter(openvpn_proxy_fuzz)
  add_executable(openvpn_packet_fuzz fuzz_packet.cpp)
  configure_adapter(openvpn_packet_fuzz)
  target_compile_definitions(openvpn_packet_fuzz PRIVATE ${test_certificates})
  foreach(target openvpn_profile_fuzz openvpn_push_fuzz openvpn_proxy_fuzz openvpn_packet_fuzz)
    target_compile_options(${target} PRIVATE -O1 -g -fno-omit-frame-pointer
      -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all)
    target_link_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus")
  configure_file(fixture.ovpn fuzz-corpus/profile.ovpn COPYONLY)
  file(READ "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn" fuzz_seed)
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus/static-challenge.ovpn"
    "static-challenge \"Synthetic code\" 1\n${fuzz_seed}")
  string(REPLACE "remote 198.51.100.1 1194" "remote vpn.example.invalid 1194" fuzz_seed "${fuzz_seed}")
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus/hostname.ovpn" "${fuzz_seed}")
endif()

if(BUILD_TESTING AND (WIN32 OR APPLE))
  # Windows and macOS run the portable ABI test; the fixtures below need Linux.
  add_executable(openvpn_abi_test test.c)
  target_link_libraries(openvpn_abi_test PRIVATE mastervpn_openvpn)
  set_target_properties(openvpn_abi_test PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES)
  if(WIN32)
    target_compile_options(openvpn_abi_test PRIVATE /W3 /wd4996)
  else()
    target_compile_options(openvpn_abi_test PRIVATE -Wall -Wextra)
  endif()
  add_test(NAME openvpn_abi COMMAND openvpn_abi_test "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn")
  set_tests_properties(openvpn_abi PROPERTIES TIMEOUT 30)
elseif(BUILD_TESTING)
  add_executable(openvpn_profile_smoke fuzz_profile.cpp fuzz_profile_smoke.cpp)
  target_link_libraries(openvpn_profile_smoke PRIVATE mastervpn_openvpn)
  target_compile_options(openvpn_profile_smoke PRIVATE -Wall -Wextra -Werror)
  set_target_properties(openvpn_profile_smoke PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES)
  add_test(NAME openvpn_profile_mutations COMMAND openvpn_profile_smoke "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn")
  set_tests_properties(openvpn_profile_mutations PROPERTIES TIMEOUT 60)
  add_executable(openvpn_push_smoke fuzz_push.cpp fuzz_corpus_smoke.cpp)
  configure_adapter(openvpn_push_smoke)
  add_test(NAME openvpn_push_mutations COMMAND openvpn_push_smoke "${CMAKE_CURRENT_SOURCE_DIR}/fuzz-push-corpus" 65536)
  set_tests_properties(openvpn_push_mutations PROPERTIES TIMEOUT 60)
  add_executable(openvpn_proxy_smoke fuzz_proxy.cpp fuzz_corpus_smoke.cpp)
  configure_adapter(openvpn_proxy_smoke)
  add_test(NAME openvpn_proxy_mutations COMMAND openvpn_proxy_smoke "${CMAKE_CURRENT_SOURCE_DIR}/fuzz-proxy-corpus" 70000)
  set_tests_properties(openvpn_proxy_mutations PROPERTIES TIMEOUT 60)
  add_executable(openvpn_packet_smoke fuzz_packet.cpp fuzz_corpus_smoke.cpp)
  configure_adapter(openvpn_packet_smoke)
  target_compile_definitions(openvpn_packet_smoke PRIVATE ${test_certificates})
  add_test(NAME openvpn_packet_mutations COMMAND openvpn_packet_smoke "${CMAKE_CURRENT_SOURCE_DIR}/fuzz-packet-corpus" 8192)
  set_tests_properties(openvpn_packet_mutations PROPERTIES TIMEOUT 60)
  add_executable(openvpn_abi_test test.c)
  target_link_libraries(openvpn_abi_test PRIVATE mastervpn_openvpn)
  target_compile_options(openvpn_abi_test PRIVATE -Wall -Wextra -Werror)
  add_test(NAME openvpn_abi COMMAND openvpn_abi_test "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn")
  set_tests_properties(openvpn_abi PROPERTIES TIMEOUT 20)
  add_adapter(mastervpn_openvpn_test_transport)
  target_compile_definitions(mastervpn_openvpn_test_transport PRIVATE OPENVPN_EXTERNAL_TRANSPORT_FACTORY MVP_OVPN_TEST_TRANSPORT)
  add_executable(openvpn_lifecycle_test test.c)
  target_compile_definitions(openvpn_lifecycle_test PRIVATE MVP_OVPN_TEST_TRANSPORT)
  target_compile_options(openvpn_lifecycle_test PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(openvpn_lifecycle_test PRIVATE mastervpn_openvpn_test_transport)
  add_test(NAME openvpn_lifecycle COMMAND openvpn_lifecycle_test "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn")
  set_tests_properties(openvpn_lifecycle PROPERTIES TIMEOUT 20)
  add_executable(openvpn_tun_test test_tun.cpp)
  add_core_dependencies(openvpn_tun_test)
  use_core_overlay(openvpn_tun_test)
  if(MVP_OVPN_PHONE)
    target_compile_definitions(openvpn_tun_test PRIVATE MVP_OVPN_PHONE)
  endif()
  target_include_directories(openvpn_tun_test BEFORE PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_definitions(openvpn_tun_test PRIVATE NO_LZO MVP_OVPN_BUILDING USE_TUN_BUILDER
    OPENVPN_CORE_API_VISIBILITY_HIDDEN OPENVPN_EXTERNAL_TRANSPORT_FACTORY MVP_OVPN_TEST_TRANSPORT MVP_OVPN_CONTROL_TEST)
  add_test(NAME openvpn_tun COMMAND openvpn_tun_test "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn")
  set_tests_properties(openvpn_tun PROPERTIES TIMEOUT 20)
  add_executable(openvpn_proxy_test test_proxy.cpp)
  configure_adapter(openvpn_proxy_test)
  add_test(NAME openvpn_proxy COMMAND openvpn_proxy_test)
  set_tests_properties(openvpn_proxy PROPERTIES TIMEOUT 60)
  add_executable(openvpn_rekey_test test_rekey.cpp)
  configure_adapter(openvpn_rekey_test)
  # Core's own test certificates.
  add_test(NAME openvpn_rekey COMMAND openvpn_rekey_test "${OPENVPN3_SOURCE_DIR}/test/ssl")
  set_tests_properties(openvpn_rekey PROPERTIES TIMEOUT 20)
  add_executable(openvpn_crl_test test_crl.cpp)
  configure_adapter(openvpn_crl_test)
  add_test(NAME openvpn_crl COMMAND openvpn_crl_test)
  set_tests_properties(openvpn_crl PROPERTIES TIMEOUT 20)
  # Those link a shared library and approve as Linux does.
  if(MVP_OVPN_RUST_TEST AND NOT MVP_OVPN_PHONE)
    find_program(CARGO cargo REQUIRED)
    set(rust_test "${CMAKE_CURRENT_BINARY_DIR}/openvpn_rust_test")
    # Cargo tracks changes in the shared Rust policy dependency on every build.
    add_custom_target(openvpn_rust_abi ALL
      COMMAND "${CARGO}" rustc --locked --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
        --target-dir "${CMAKE_CURRENT_BINARY_DIR}/rust-target" --bin openvpn-rust-test -- -Dwarnings
        -L "native=$<TARGET_FILE_DIR:mastervpn_openvpn_test_transport>"
        -l dylib=mastervpn_openvpn_test_transport
        -C "link-arg=-Wl,-rpath,$<TARGET_FILE_DIR:mastervpn_openvpn_test_transport>"
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${CMAKE_CURRENT_BINARY_DIR}/rust-target/debug/openvpn-rust-test" "${rust_test}"
      BYPRODUCTS "${rust_test}"
      DEPENDS mastervpn_openvpn_test_transport
      VERBATIM)
    add_test(NAME openvpn_rust_abi COMMAND "${rust_test}")
    set_tests_properties(openvpn_rust_abi PROPERTIES TIMEOUT 20)
    add_custom_target(openvpn_guard_lab ALL
      COMMAND "${CARGO}" rustc --locked --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
        --target-dir "${CMAKE_CURRENT_BINARY_DIR}/rust-target" --bin openvpn-guard-lab -- -Dwarnings
        -L "native=$<TARGET_FILE_DIR:mastervpn_openvpn>" -l dylib=mastervpn_openvpn
        -C "link-arg=-Wl,-rpath,$<TARGET_FILE_DIR:mastervpn_openvpn>"
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${CMAKE_CURRENT_BINARY_DIR}/rust-target/debug/openvpn-guard-lab" "${CMAKE_CURRENT_BINARY_DIR}/openvpn_guard_lab"
      BYPRODUCTS "${CMAKE_CURRENT_BINARY_DIR}/openvpn_guard_lab"
      DEPENDS mastervpn_openvpn openvpn_rust_abi VERBATIM)
  endif()
endif()
