# Building for Windows

**Unverified.** No Windows build of this directory has been made: `platform_windows.c`, `trust_windows.c` and the Windows
part of `patches/0001` have never been compiled. The steps are read from openconnect 9.21's `configure.ac` and sources.

MinGW-w64 is the only toolchain upstream supports. Output: `openconnect-helper.exe` and `libopenconnect-5.dll`, side by side.

1. **Toolchain.** A pinned MinGW-w64 GCC with the UCRT and a POSIX shell with `make`, `patch`, `pkg-config`. Pin the
   compiler by version and SHA-256; do not take a rolling MSYS2 state. Cross-building on Linux avoids the shell on Windows.
2. **Libraries**, static, for the same toolchain: OpenSSL, libxml2, zlib. Take them from the vcpkg commit in
   `packaging/windows/build-openvpn.ps1`, so that both engines have one OpenSSL version, with the triplet
   `x64-mingw-static`. The `x64-windows-static` libraries of that script are MSVC's and do not link here.
3. **Library.** `fetch-source.sh SRC`, then with `PKG_CONFIG_PATH` at those libraries and `PKG_CONFIG="pkg-config --static"`:

   ```sh
   build-library.sh SRC PREFIX --host=x86_64-w64-mingw32 LDFLAGS="-static-libgcc -Wl,--dynamicbase,--nxcompat,--high-entropy-va"
   ```

   Libtool drops static libraries from a DLL if it finds only `.a` files without `.la`; then link with
   `-Wl,-Bstatic`. Check that `objdump -p libopenconnect-5.dll` names system DLLs only. Upstream wants `wintun.dll` and
   makensis only for its own installer.
4. **Helper.** From this directory:

   ```sh
   x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 \
     -D__USE_MINGW_ANSI_STDIO=1 -fstack-protector-strong -I PREFIX/include -o openconnect-helper.exe \
     helper.c platform_windows.c trust_windows.c channel.c forms.c report.c text.c \
     -L PREFIX/lib -lopenconnect -lws2_32 -lcrypt32 -static-libgcc \
     -Wl,--dynamicbase,--nxcompat,--high-entropy-va
   ```

   `libssp` and `libwinpthread` must be linked statically if the toolchain brings them in.
5. **Check on Windows**, in this order: the policies of `platform_confine()` with OpenSSL and CryptoAPI in use; the packet
   pipe with packets both ways at once for minutes; a reconnect under load; closing each pipe; `system` trust with a public
   server, a wrong name, an IP address as host, and an authority that Windows has not fetched yet (refused).
