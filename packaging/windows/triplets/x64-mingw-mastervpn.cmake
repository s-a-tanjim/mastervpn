# vcpkg's x64-mingw-static for the libraries inside libopenconnect-5.dll
# (build-openconnect.ps1), with release builds only and these additions.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_CMAKE_SYSTEM_NAME MinGW)
set(VCPKG_ENV_PASSTHROUGH_UNTRACKED PATH)
set(VCPKG_BUILD_TYPE release)

# The port gives OpenSSL directories of the build machine, for settings, engines
# and modules. Someone could create them on a user's computer, and an openssl.cnf
# there could load a DLL. So no settings are loaded, and with a context OpenSSL
# asks HKEY_LOCAL_MACHINE for its directories and has none where that names none.
set(OPENSSL_NO_AUTOLOAD_CONFIG ON)
set(VCPKG_C_FLAGS "-fstack-protector-strong -DOSSL_WINCTX=MasterVPN")
set(VCPKG_CXX_FLAGS "-fstack-protector-strong")

# The same for libxml2's catalogue file, and for modules, which nothing here uses.
if(PORT STREQUAL "libxml2")
  set(VCPKG_CMAKE_CONFIGURE_OPTIONS -DLIBXML2_WITH_CATALOG=OFF -DLIBXML2_WITH_MODULES=OFF)
endif()
