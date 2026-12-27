# vcpkg's x64-mingw-static for the libraries inside libopenconnect-5.dll
# (build-openconnect.ps1), with release builds only and two additions.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_CMAKE_SYSTEM_NAME MinGW)
set(VCPKG_ENV_PASSTHROUGH_UNTRACKED PATH)
set(VCPKG_BUILD_TYPE release)

# vcpkg builds OpenSSL for MinGW with the directory /etc/ssl, which Windows reads
# as \etc\ssl on the current drive. Any user may create that, and an openssl.cnf
# in it could load a DLL. The port passes no-autoload-config for this.
set(OPENSSL_NO_AUTOLOAD_CONFIG ON)

set(VCPKG_C_FLAGS "-fstack-protector-strong")
set(VCPKG_CXX_FLAGS "-fstack-protector-strong")
