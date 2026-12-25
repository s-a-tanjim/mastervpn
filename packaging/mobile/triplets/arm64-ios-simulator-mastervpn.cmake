# vcpkg's arm64-ios-simulator for the libraries of build-openvpn.sh: release builds only, for
# the app's lowest iOS version.
set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_CMAKE_SYSTEM_NAME iOS)
set(VCPKG_OSX_ARCHITECTURES arm64)
set(VCPKG_OSX_SYSROOT iphonesimulator)
set(VCPKG_OSX_DEPLOYMENT_TARGET 15.0)
set(VCPKG_BUILD_TYPE release)

# What the NDK does for Android.
set(VCPKG_C_FLAGS "-fstack-protector-strong")
set(VCPKG_CXX_FLAGS "-fstack-protector-strong")

# An app has no openssl.cnf of its own, so OpenSSL must not look for one.
set(OPENSSL_NO_AUTOLOAD_CONFIG ON)
