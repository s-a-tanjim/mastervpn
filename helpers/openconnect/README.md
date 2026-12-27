# OpenConnect helper

Runs libopenconnect for the controller on Windows and macOS, without privileges and without a tunnel device: AnyConnect,
GlobalProtect and Fortinet over TLS. It takes one attempt's options and secrets, reports what the server assigned, and
then exchanges IP packets with the controller. `channel.h` specifies everything between the two.

| File | |
| --- | --- |
| `channel.h`, `channel.c` | the channel's specification; the start message's parser |
| `forms.c` | which field of a sign-in form gets which credential |
| `report.c`, `text.c` | the report's text; text checks and wiping |
| `helper.c` | the attempt: options, callbacks, certificate rules |
| `platform_unix.c`, `platform_windows.c`, `trust_windows.c` | channel ends, confinement, interface binding, system trust |
| `source.env`, `fetch-source.sh`, `patches/`, `build-library.sh` | openconnect 9.21, pinned, and what is changed in it |

```sh
make check                                    # no library or server needed
./fetch-source.sh SRC && ./build-library.sh SRC PREFIX
make PREFIX=PREFIX check-library              # the helper against local servers in Python
```

What the helper gives up once it has read its options:

- **macOS, Linux:** refuses root; no child process, no core file, no file written; every descriptor but the channel closed.
- **Windows:** refuses to run outside a job of one process that ends with the controller; no generated code, no remote or
  low-integrity DLLs, no extension points; Windows' own DLLs only after the start. The job, not a mitigation policy,
  forbids child processes. Not set: Microsoft-signed DLLs only (libopenconnect is not) and no win32k calls (untested with
  CryptoAPI).

A browser sign-in listens on `[::1]:29786`, the only port Cisco's sign-in pages use. If another program has it, the
attempt ends with a status of its own. Any local program, and perhaps a web page, can reach it and make the sign-in fail.
The token itself is encrypted to a key made for the attempt, which exists only in the helper's memory.

Linux builds are for tests: their interface option only prefers the interface. `WINDOWS-BUILD.md` covers Windows.
