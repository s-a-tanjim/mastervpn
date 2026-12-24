# Building for Windows

**Unverified.** `platform_windows.c`, `trust_windows.c` and the patches compile on Windows; no DLL or helper has been
linked or run there.

[`packaging/windows/build-openconnect.ps1`](../../packaging/windows/build-openconnect.ps1) builds `openconnect-helper.exe` and
`libopenconnect-5.dll` into `target\openconnect-stage`. It fetches the pinned MinGW-w64 GCC, the only kind of toolchain upstream
supports, and a POSIX shell, builds the libraries with vcpkg, and runs
[`build-openconnect.sh`](../../packaging/windows/build-openconnect.sh) for the library and the helper.

- Both files link GCC's runtime (libgcc, libssp, winpthread) statically; `-static-libgcc` covers only the first. The library
  is built with `CC="...-gcc --static"`, because libtool takes the spelling `-static` for itself and then makes an archive
  instead of a DLL. The helper is linked without libtool, with `-static`, which needs the library's import library by its path.
- `openconnect_payload.py record` ends the build if either file imports a DLL that is not part of Windows.
- `build-openconnect.sh` has its own list of the helper's C files: add a new one there as well as in the `Makefile`.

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
