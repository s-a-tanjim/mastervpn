#!/usr/bin/env python3
"""The staging directory of the OpenConnect helper, target/openconnect-stage, on Windows and macOS.

    openconnect_payload.py record windows|macos DIR   after a build: check it, write SOURCE.txt and manifest.json
    openconnect_payload.py verify windows|macos DIR   before packaging: check it against its manifest and this source tree

build-openconnect.ps1 and build-openconnect.sh fill the directory; build-installer.ps1 and build-pkg.sh package it
when it exists. `verify` refuses a directory that lacks a file, holds another one, was changed, or was built from
other sources or pins than the tree now has, so an old build is never shipped by accident.
"""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "manifest.json"
RECORD = "SOURCE.txt"
LICENSES = ("LICENSE-openconnect.txt", "LICENSE-openssl.txt")
FILES = {
    "windows": ("openconnect-helper.exe", "libopenconnect-5.dll", *LICENSES, "LICENSE-libxml2.txt",
                "LICENSE-zlib.txt", "LICENSE-mingw-w64.txt"),
    "macos": ("openconnect-helper", "libopenconnect.5.dylib", *LICENSES),
}
# What a build of each system is made from, besides helpers/openconnect.
SCRIPTS = {
    "windows": ("packaging/windows/build-openconnect.ps1", "packaging/windows/build-openconnect.sh",
                "packaging/windows/build-openvpn.ps1", "packaging/windows/triplets/x64-mingw-mastervpn.cmake"),
    "macos": ("packaging/macos/build-openconnect.sh", "packaging/macos/build-openvpn.sh"),
}
STATIC = {"windows": "OpenSSL, libxml2 and zlib", "macos": "OpenSSL"}
# The DLLs of Windows that the helper and its library may import. Any other name would be looked up beside the
# helper first, and is not there.
SYSTEM_DLLS = {f"{name}.dll" for name in
               "advapi32 bcrypt crypt32 gdi32 iphlpapi kernel32 ntdll ole32 secur32 shell32 shlwapi user32 ws2_32".split()}
LIBRARY = "libopenconnect-5.dll"
AMD64 = 0x8664
# A directory of the build machine from which OpenSSL or libxml2 would load code or settings (triplets/).
BUILD_DIRECTORY = re.compile(rb'(?:OPENSSLDIR: "|file://)?[A-Za-z]:[/\\][^\0"]*(?:engines-3|ossl-modules|etc/ssl|xml/catalog)(?=[\0"])')
HARDENING = {0x20: "high-entropy ASLR", 0x40: "ASLR", 0x100: "DEP"}


class Refused(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def pins(root=ROOT):
    """The values of source.env."""
    text = (root / "helpers/openconnect/source.env").read_text()
    return dict(re.findall(r"^(\w+)=(.*)$", text, re.MULTILINE))


def vcpkg_commit(system, root=ROOT):
    name, pattern = {"windows": ("windows/build-openvpn.ps1", r"^\$VcpkgCommit = '([0-9a-f]{40})'$"),
                     "macos": ("macos/build-openvpn.sh", r"^VCPKG_COMMIT=([0-9a-f]{40})$")}[system]
    return re.search(pattern, (root / "packaging" / name).read_text(), re.MULTILINE).group(1)


def inputs(system, root=ROOT):
    """One hash over everything of this repository that the build is made from."""
    helper = root / "helpers/openconnect"
    paths = [path for pattern in ("*.c", "*.h", "*.sh", "Makefile", "source.env", "patches/*.patch")
             for path in helper.glob(pattern)]
    paths += [root / name for name in SCRIPTS[system]]
    lines = sorted(f"{path.relative_to(root).as_posix()} {sha256(path.read_bytes())}" for path in paths)
    return sha256("\n".join(lines).encode())


def read_pe(data):
    """(machine, hardening flags, names of the imported DLLs) of a 64-bit Windows program or DLL."""
    try:
        header = struct.unpack_from("<I", data, 0x3C)[0]
        optional = header + 24
        if data[:2] != b"MZ" or data[header:header + 4] != b"PE\0\0" or data[optional:optional + 2] != b"\x0b\x02":
            raise Refused("not a 64-bit Windows program")
        machine, sections = struct.unpack_from("<HH", data, header + 4)
        table = optional + struct.unpack_from("<H", data, header + 20)[0]
        flags = struct.unpack_from("<H", data, optional + 70)[0]
        imports, delayed = (struct.unpack_from("<I", data, optional + 112 + 8 * index)[0] for index in (1, 13))

        def at(address):
            for index in range(sections):
                size, start, raw_size, raw = struct.unpack_from("<IIII", data, table + 40 * index + 8)
                if start <= address < start + max(size, raw_size):
                    return address - start + raw
            raise Refused("an address outside every section")

        if delayed:
            raise Refused("it loads DLLs later, which this check does not read")
        names, entry = [], at(imports) if imports else None
        while entry is not None and (name := struct.unpack_from("<I", data, entry + 12)[0]):
            start = at(name)
            names.append(data[start:data.index(b"\0", start)].decode("ascii").lower())
            entry += 20
    except (struct.error, ValueError) as error:
        raise Refused(f"unreadable: {error}") from error
    return machine, flags, names


def check_pe(name, data):
    machine, flags, imported = read_pe(data)
    if machine != AMD64:
        raise Refused(f"{name}: not for x64")
    missing = [text for flag, text in HARDENING.items() if not flags & flag]
    if missing:
        raise Refused(f"{name}: built without {', '.join(missing)}")
    allowed = SYSTEM_DLLS | (set() if name == LIBRARY else {LIBRARY})
    foreign = sorted({dll for dll in imported if dll not in allowed and not dll.startswith("api-ms-win-")})
    if foreign:
        raise Refused(f"{name}: imports {', '.join(foreign)}, not known as part of Windows")
    if found := BUILD_DIRECTORY.search(data):
        raise Refused(f"{name}: would load from {found[0].decode('ascii', 'replace')}, a path of the build machine")
    if name != LIBRARY and LIBRARY not in imported:
        raise Refused(f"{name}: does not import {LIBRARY}")


def read_stage(system, directory, names):
    """The content of each file; the directory holds exactly `names`, all regular files."""
    found = {path.name for path in directory.iterdir()}
    if found != set(names):
        raise Refused(f"missing: {sorted(set(names) - found)}; unexpected: {sorted(found - set(names))}")
    contents = {}
    for name in names:
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise Refused(f"{name} is not a regular file")
        contents[name] = path.read_bytes()
        if not contents[name]:
            raise Refused(f"{name} is empty")
    if system == "windows":
        for name in names:
            if name.endswith((".exe", ".dll")):
                check_pe(name, contents[name])
    return contents


def source_record(system, root=ROOT):
    pin = pins(root)
    patches = "".join(f"  helpers/openconnect/patches/{path.name}\n"
                      for path in sorted((root / "helpers/openconnect/patches").glob("*.patch")))
    return (f"{FILES[system][1]} is openconnect's library (LGPL-2.1), changed by MasterVPN.\n"
            f"openconnect {pin['OPENCONNECT_VERSION']}\n  {pin['OPENCONNECT_URL']}\n"
            f"  sha256 {pin['OPENCONNECT_SHA256']}\n"
            f"Changes, in the MasterVPN repository:\n{patches}"
            f"Built by helpers/openconnect/build-library.sh, called from {SCRIPTS[system][0]}.\n"
            f"{STATIC[system]} inside it: vcpkg commit {vcpkg_commit(system, root)}.\n"
            f"{FILES[system][0]} is part of MasterVPN and loads the library from beside itself, so a changed build\n"
            "of the library can take its place.\n")


def manifest(system, contents, root=ROOT):
    return {"system": system, "openconnect": pins(root)["OPENCONNECT_SHA256"], "inputs": inputs(system, root),
            "files": {name: sha256(data) for name, data in sorted(contents.items())}}


def record(system, directory, root=ROOT):
    read_stage(system, directory, FILES[system])
    (directory / RECORD).write_text(source_record(system, root), newline="\n")
    contents = read_stage(system, directory, (*FILES[system], RECORD))
    text = json.dumps(manifest(system, contents, root), indent=2) + "\n"
    (directory / MANIFEST).write_text(text, newline="\n")


def verify(system, directory, root=ROOT):
    contents = read_stage(system, directory, (*FILES[system], RECORD, MANIFEST))
    try:
        recorded = json.loads(contents.pop(MANIFEST))
    except ValueError as error:
        raise Refused(f"{MANIFEST}: {error}") from error
    expected = manifest(system, contents, root)
    if not isinstance(recorded, dict) or recorded.keys() != expected.keys():
        raise Refused(f"{MANIFEST} is not one of this version")
    if recorded["files"] != expected["files"]:
        raise Refused("a file changed after the build")
    if recorded != expected:
        raise Refused("built from other sources or pins than this tree has; build it again")


def main(arguments):
    actions = {"record": record, "verify": verify}
    if len(arguments) != 3 or arguments[0] not in actions or arguments[1] not in FILES:
        print(__doc__, file=sys.stderr)
        return 2
    action, system, directory = arguments
    try:
        actions[action](system, Path(directory))
    except (Refused, OSError) as error:
        print(f"{directory}: {error}", file=sys.stderr)
        return 1
    print(f"{directory}: {'recorded' if action == 'record' else 'as built'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
