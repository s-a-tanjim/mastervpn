cmake_minimum_required(VERSION 3.24)
project(mastervpn_openvpn_spike LANGUAGES C CXX)

include(CTest)
include(FetchContent)
option(MVP_OVPN_RUST_TEST "Build the Rust ABI ownership test" ON)
option(MVP_OVPN_FUZZ "Build the Clang/libFuzzer profile target" OFF)
if(MVP_OVPN_FUZZ AND NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  message(FATAL_ERROR "MVP_OVPN_FUZZ requires Clang with the libFuzzer runtime")
endif()
set(OPENVPN3_SOURCE_DIR "" CACHE PATH "Verified OpenVPN 3.11.8 source; empty downloads the pinned archive")
if(NOT OPENVPN3_SOURCE_DIR)
  FetchContent_Declare(openvpn3
    URL https://codeload.github.com/OpenVPN/openvpn3/tar.gz/4f3bdef73245d4ee9e8216c5d65baccc9568f6ef
    URL_HASH SHA256=522faf3f7485117423a9c398606062105c4453c11d4d5ebab45e7c209cc3a9ef
    DOWNLOAD_EXTRACT_TIMESTAMP FALSE
    SOURCE_SUBDIR mastervpn-no-upstream-targets)
  FetchContent_MakeAvailable(openvpn3)
  set(OPENVPN3_SOURCE_DIR "${openvpn3_SOURCE_DIR}")
endif()
list(APPEND CMAKE_MODULE_PATH "${OPENVPN3_SOURCE_DIR}/cmake")
include(findcoredeps)
include(core_overlay.cmake)

function(configure_adapter target)
  add_core_dependencies(${target})
  target_include_directories(${target} BEFORE PRIVATE "${core_overlay}")
  target_include_directories(${target} PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_definitions(${target} PRIVATE MVP_OVPN_BUILDING USE_TUN_BUILDER OPENVPN_CORE_API_VISIBILITY_HIDDEN)
  set_target_properties(${target} PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES)
endfunction()
function(add_adapter target)
  add_library(${target} SHARED adapter.cpp)
  configure_adapter(${target})
endfunction()
add_adapter(mastervpn_openvpn)

if(MVP_OVPN_FUZZ)
  # Compile Core into this target so feedback covers the parser, not just its caller.
  add_executable(openvpn_profile_fuzz fuzz_profile.cpp adapter.cpp)
  configure_adapter(openvpn_profile_fuzz)
  target_compile_options(openvpn_profile_fuzz PRIVATE -O1 -g -fno-omit-frame-pointer
    -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all)
  target_link_options(openvpn_profile_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus")
  configure_file(fixture.ovpn fuzz-corpus/profile.ovpn COPYONLY)
  file(READ "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn" fuzz_seed)
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus/static-challenge.ovpn"
    "static-challenge \"Synthetic code\" 1\n${fuzz_seed}")
  string(REPLACE "remote 198.51.100.1 1194" "remote vpn.example.invalid 1194" fuzz_seed "${fuzz_seed}")
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus/hostname.ovpn" "${fuzz_seed}")
endif()

if(BUILD_TESTING)
  add_executable(openvpn_profile_smoke fuzz_profile.cpp fuzz_profile_smoke.cpp)
  target_link_libraries(openvpn_profile_smoke PRIVATE mastervpn_openvpn)
  target_compile_options(openvpn_profile_smoke PRIVATE -Wall -Wextra -Werror)
  set_target_properties(openvpn_profile_smoke PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES)
  add_test(NAME openvpn_profile_mutations COMMAND openvpn_profile_smoke "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn")
  set_tests_properties(openvpn_profile_mutations PROPERTIES TIMEOUT 60)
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
  target_include_directories(openvpn_tun_test BEFORE PRIVATE "${core_overlay}" "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_definitions(openvpn_tun_test PRIVATE MVP_OVPN_BUILDING USE_TUN_BUILDER
    OPENVPN_CORE_API_VISIBILITY_HIDDEN OPENVPN_EXTERNAL_TRANSPORT_FACTORY MVP_OVPN_TEST_TRANSPORT MVP_OVPN_CONTROL_TEST)
  add_test(NAME openvpn_tun COMMAND openvpn_tun_test "${CMAKE_CURRENT_SOURCE_DIR}/fixture.ovpn")
  set_tests_properties(openvpn_tun PROPERTIES TIMEOUT 20)
  if(MVP_OVPN_RUST_TEST)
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
