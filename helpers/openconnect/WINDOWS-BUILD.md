# Building for Windows

**Unverified.** No Windows build of this directory has been made: `platform_windows.c`, `trust_windows.c` and the Windows
parts of patches 0001, 0005 and 0006 have never been compiled. The steps are read from openconnect 9.21's `configure.ac` and sources.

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

## For the Windows tester

**Policies.** `platform_confine()` sets them after START, so look while a session is up. In an elevated PowerShell:

```powershell
$id = (Get-CimInstance Win32_Service -Filter "Name='MasterVPNOpenConnect'").ProcessId
$m = Get-ProcessMitigation -Id $id
$m.DynamicCode; $m.ImageLoad; $m.ExtensionPoint; $m.ChildProcess
```

| Set by the helper | In `Get-ProcessMitigation` |
| --- | --- |
| `ProhibitDynamicCode` | `DynamicCode`: `BlockDynamicCode` ON |
| `NoRemoteImages` | `ImageLoad`: `BlockRemoteImageLoads` ON |
| `NoLowMandatoryLabelImages` | `ImageLoad`: `BlockLowLabelImageLoads` ON |
| `PreferSystem32Images` | `ImageLoad`: `PreferSystem32` ON |
| `DisableExtensionPoints` | `ExtensionPoint`: `DisableExtensionPoints` ON |
| not set: the job forbids child processes | `ChildProcess`: `DisallowChildProcessCreation` not ON |

The names in the right column are from the module's documentation, not from a run.

**Process Explorer**, run as administrator:

- Columns "User Name" (`NT SERVICE\MasterVPNOpenConnect`), "Integrity Level", "DEP Status" and "ASLR Enabled" (both on).
- Properties, "Job": one active process at most, kill on job close.
- Properties, "Security": only `SeChangeNotifyPrivilege`.

**Behaviour**, in this order:

1. A sign-in and a session with the policies set, with `system` trust and with a pin.
2. Packets both ways at once for minutes; a reconnect under load; closing each pipe.
3. `system` trust with a public server, a wrong name, an IP address as host, and an authority that Windows has not fetched
   yet (refused).
4. Browser sign-in: `Get-NetTCPConnection -LocalPort 29786 -State Listen` shows the helper alone. A second program that
   binds `[::1]:29786` with `SO_REUSEADDR` gets an error. With the port taken first, the helper ends with status 13. Two
   sign-ins in a row work: the first connection may hold the port for a while.
5. A stop during a session logs out at the server. It goes through the library's command sockets, a loopback TCP pair, which
   the network guard must let this process have.
