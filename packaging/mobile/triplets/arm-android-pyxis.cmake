# vcpkg's arm-neon-android for the libraries of build-openvpn.sh: release builds
# only, the app's lowest API level, and the static C++ runtime.
set(VCPKG_TARGET_ARCHITECTURE arm)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_CMAKE_SYSTEM_NAME Android)
set(VCPKG_CMAKE_SYSTEM_VERSION 29)
set(VCPKG_MAKE_BUILD_TRIPLET "--host=armv7a-linux-androideabi")
set(VCPKG_CMAKE_CONFIGURE_OPTIONS -DANDROID_ABI=armeabi-v7a -DANDROID_ARM_NEON=ON)
set(VCPKG_BUILD_TYPE release)

# An app has no openssl.cnf of its own, so OpenSSL must not look for one.
set(OPENSSL_NO_AUTOLOAD_CONFIG ON)
