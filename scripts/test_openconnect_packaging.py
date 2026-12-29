#!/usr/bin/env python3
"""Offline checks of how the OpenConnect helper is packaged for Windows and macOS; builds and installs nothing."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
import unittest.mock
import xml.etree.ElementTree as ElementTree

ROOT = Path(__file__).resolve().parents[1]
WINDOWS, MACOS = ROOT / "packaging/windows", ROOT / "packaging/macos"
WIX = "{http://schemas.microsoft.com/wix/2006/wi}"
try:
    import winreg  # noqa: F401
except ImportError:
    # installer-smoke.py reads the registry only when it runs.
    sys.modules["winreg"] = types.ModuleType("winreg")


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


payload = load(ROOT / "packaging/openconnect_payload.py")
hardening = load(ROOT / "packaging/binary_hardening.py")
installer = load(ROOT / "scripts/windows/installer-smoke.py")


def program(*imported, flags=0x160, machine=0x8664, delayed=0):
    """A 64-bit Windows program that has headers and an import table and nothing else."""
    names, table = b"", b""
    for name in imported:
        table += struct.pack("<IIIII", 0, 0, 0, 0x1000 + 20 * (len(imported) + 1) + len(names), 0)
        names += name.encode() + b"\0"
    section = table + bytes(20) + names
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<H", optional, 70, flags)
    struct.pack_into("<I", optional, 112 + 8, 0x1000)
    struct.pack_into("<I", optional, 112 + 8 * 13, delayed)
    head = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 240, 0x22)
    head += optional + b".idata\0\0" + struct.pack("<IIII", len(section), 0x1000, len(section), 512) + bytes(16)
    return head.ljust(512, b"\0") + section


HELPER = program("KERNEL32.dll", "libopenconnect-5.dll", "api-ms-win-crt-stdio-l1-1-0.dll")
LIBRARY = program("KERNEL32.dll", "WS2_32.dll", "bcrypt.dll")


class Stage(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name, "tree")
        self.stage = Path(directory.name, "stage")
        self.stage.mkdir()
        shutil.copytree(ROOT / "helpers/openconnect", self.root / "helpers/openconnect")
        for names in payload.SCRIPTS.values():
            for name in names:
                (self.root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / name, self.root / name)

    def fill(self, system):
        for name in payload.FILES[system]:
            (self.stage / name).write_bytes(HELPER if name.endswith(".exe") else LIBRARY if name.endswith(".dll") else b"text")

    def refused(self, reason, action=payload.verify, system="windows"):
        with self.assertRaisesRegex(payload.Refused, reason):
            action(system, self.stage, self.root)

    def test_a_build_is_accepted_as_it_was_recorded(self):
        for system in payload.FILES:
            with self.subTest(system=system):
                shutil.rmtree(self.stage)
                self.stage.mkdir()
                self.fill(system)
                payload.record(system, self.stage, self.root)
                payload.verify(system, self.stage, self.root)
                text = (self.stage / payload.RECORD).read_text()
                self.assertIn(payload.pins(self.root)["OPENCONNECT_SHA256"], text)
                self.assertIn(payload.vcpkg_commit(system, self.root), text)

    def test_a_changed_missing_or_added_file_is_refused(self):
        self.fill("windows")
        payload.record("windows", self.stage, self.root)
        notice = self.stage / "LICENSE-zlib.txt"
        notice.write_bytes(b"other")
        self.refused("changed after the build")
        notice.unlink()
        self.refused("missing: .*zlib")
        notice.symlink_to(self.stage / "LICENSE-openssl.txt")
        self.refused("not a regular file")
        notice.unlink()
        notice.write_bytes(b"text")
        (self.stage / "version.dll").write_bytes(LIBRARY)
        self.refused("unexpected: .*version.dll")

    def test_a_build_from_other_sources_is_refused(self):
        self.fill("windows")
        payload.record("windows", self.stage, self.root)
        self.refused("not regular|missing|not one of", system="macos")
        for name in ("helpers/openconnect/patches/0002-openssl-modern-tls.patch", "packaging/windows/build-openconnect.ps1"):
            with self.subTest(name=name):
                path = self.root / name
                before = path.read_bytes()
                path.write_bytes(before + b"\n")
                self.refused("build it again")
                path.write_bytes(before)
        payload.verify("windows", self.stage, self.root)

    def test_a_program_that_windows_would_load_unsafely_is_refused(self):
        cases = {"imports libssp-0.dll": program("libopenconnect-5.dll", "libssp-0.dll"),
                 "without ASLR": program("libopenconnect-5.dll", flags=0x120),
                 "without DEP": program("libopenconnect-5.dll", flags=0x60),
                 "not for x64": program("libopenconnect-5.dll", machine=0xAA64),
                 "does not import": program("KERNEL32.dll"),
                 "loads DLLs later": program("libopenconnect-5.dll", delayed=0x1000),
                 "not a 64-bit": b"MZ" + bytes(100),
                 "unreadable": HELPER[:90],
                 "is empty": b""}
        for reason, content in cases.items():
            with self.subTest(reason=reason):
                self.fill("windows")
                (self.stage / "openconnect-helper.exe").write_bytes(content)
                self.refused(reason, payload.record)

    def test_a_library_that_needs_the_compilers_dlls_is_refused(self):
        for name in ("libgcc_s_seh-1.dll", "libssp-0.dll", "libwinpthread-1.dll"):
            with self.subTest(name=name):
                self.fill("windows")
                (self.stage / payload.LIBRARY).write_bytes(program("KERNEL32.dll", name))
                self.refused(f"{payload.LIBRARY}: imports {name}", payload.record)

    def test_a_library_that_would_load_from_the_build_machine_is_refused(self):
        for path in (b'ENGINESDIR: "D:/a/tree/target/vcpkg/installed/x64/lib/engines-3"', b"D:\\build\\lib\\ossl-modules",
                     b'OPENSSLDIR: "C:/tools/msys2/etc/ssl"', b"file://D:/a/tree/packages/libxml2/etc/xml/catalog"):
            with self.subTest(path=path):
                self.fill("windows")
                (self.stage / payload.LIBRARY).write_bytes(LIBRARY + b"\0" + path + b"\0")
                self.refused("a path of the build machine", payload.record)

    def test_both_systems_take_openssl_from_one_vcpkg(self):
        self.assertEqual(payload.vcpkg_commit("windows"), payload.vcpkg_commit("macos"))


class Hardening(unittest.TestCase):
    def test_a_windows_program_needs_every_flag(self):
        everything = 0x20 | 0x40 | 0x100 | 0x4000
        self.assertEqual(hardening.missing_from_pe(program("KERNEL32.dll", flags=everything)), [])
        for flag, name in ((0x20, "high-entropy ASLR"), (0x40, "ASLR"), (0x100, "DEP"), (0x4000, "Control Flow Guard")):
            self.assertEqual(hardening.missing_from_pe(program("KERNEL32.dll", flags=everything & ~flag)), [name])

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "needs a C compiler for Linux")
    def test_a_linux_library_needs_every_protection(self):
        with tempfile.TemporaryDirectory() as directory:
            source, library = Path(directory, "library.c"), Path(directory, "library.so")
            source.write_text("void fill(char *); int f(void) { char text[64]; fill(text); return text[0]; }")
            hardened = ["-fPIC", "-shared", "-fstack-protector-strong", "-Wl,-z,relro,-z,now,-z,noexecstack"]
            for change, missing in (([], []),
                                    (["-Wl,-z,lazy"], ["binding of all symbols at the start"]),
                                    (["-Wl,-z,norelro"], ["RELRO"]),
                                    (["-Wl,-z,execstack"], ["a stack that is not executable"]),
                                    (["-fno-stack-protector"], ["a stack protector"])):
                with self.subTest(change=change):
                    subprocess.run(["cc", *hardened, *change, "-o", library, source], check=True)
                    self.assertEqual(hardening.missing_from_elf(library), missing)

    def test_the_stack_line_is_read_with_and_without_an_alignment(self):
        line = "  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 "
        for flags, alignment, sound in (("RW ", "0", True), ("RW ", "0x10", True), ("RWE", "0", False), ("RWE", "0x10", False)):
            listing = f"{line}{flags} {alignment}\n  NOTE  0x0002fc\n"
            with self.subTest(flags=flags, alignment=alignment), unittest.mock.patch.object(hardening, "readelf", return_value=listing):
                self.assertEqual("a stack that is not executable" not in hardening.missing_from_elf("program"), sound)

    def test_another_kind_of_file_is_refused(self):
        with self.assertRaises(hardening.Refused):
            hardening.check(__file__)


def wix(name):
    """A fragment with its <?define?> values filled in."""
    text = (WINDOWS / name).read_text()
    values = dict(re.findall(r'<\?define (\w+) = "([^"]*)" \?>', text))
    return ElementTree.fromstring(re.sub(r"\$\(var\.(\w+)\)", lambda match: values[match.group(1)].replace("\\", "/"), text)), values


class Installer(unittest.TestCase):
    def setUp(self):
        self.fragment, self.values = wix("openconnect-fragment.wxs")

    def test_the_configuration_only_adds_to_the_apps(self):
        usual = json.loads((ROOT / "apps/desktop/src-tauri/tauri.conf.json").read_text())["bundle"]["windows"]["wix"]
        added = json.loads((WINDOWS / "openconnect.conf.json").read_text())
        self.assertEqual(list(added), ["bundle"])
        added = added["bundle"]["windows"]["wix"]
        self.assertEqual(added.keys(), usual.keys())
        for name, extra in (("fragmentPaths", "openconnect-fragment.wxs"), ("componentGroupRefs", "OpenConnectComponents")):
            self.assertEqual(added[name][:-1], usual[name])
            self.assertTrue(added[name][-1].endswith(extra))
        for path in added["fragmentPaths"]:
            self.assertTrue((ROOT / "apps/desktop/src-tauri" / path).is_file(), path)
        self.assertEqual(self.fragment.find(f".//{WIX}ComponentGroup").get("Id"), added["componentGroupRefs"][-1])

    def test_every_staged_file_is_installed(self):
        sources = [file.get("Source") for file in self.fragment.iter(f"{WIX}File")]
        self.assertCountEqual([source.rsplit("/")[-1].rsplit("\\")[-1] for source in sources],
                              [*payload.FILES["windows"], payload.RECORD])

    def test_component_guids_are_unique(self):
        guids = [item.get("Guid") for tree in (self.fragment, wix("service-fragment.wxs")[0]) for item in tree.iter(f"{WIX}Component")]
        self.assertEqual(len(guids), len(set(guids)))

    def test_the_service_runs_on_demand_as_an_account_of_its_own(self):
        service = self.fragment.find(f".//{WIX}ServiceInstall")
        name = self.values["Service"]
        self.assertEqual((service.get("Name"), service.get("Start"), service.get("Type")), (name, "demand", "ownProcess"))
        self.assertEqual(service.get("Account"), f"NT SERVICE\\{name}")
        self.assertIsNone(service.get("Password"))
        self.assertIn(f'#define SERVICE_NAME "{name}"', (ROOT / "helpers/openconnect/platform_windows.c").read_text())
        parts = struct.unpack("<5I", hashlib.sha1(name.upper().encode("utf-16-le")).digest())
        self.assertEqual(self.values["ServiceSid"], "S-1-5-80-" + "-".join(map(str, parts)))
        self.assertEqual((installer.HELPER, installer.HELPER_SID), (name, self.values["ServiceSid"]))

    def test_only_localsystem_starts_and_changes_the_service(self):
        access = installer.service_access(self.values["ServiceSddl"])
        self.assertEqual(access, installer.HELPER_ACCESS)
        self.assertEqual(access["BA"] & {"DC", "RP", "WP", "DT", "LO", "CR", "SD", "WD", "WO"}, set())

    def test_an_install_confines_the_service_and_a_failed_upgrade_does_so_again(self):
        actions = {action.get("Id"): action for action in self.fragment.iter(f"{WIX}CustomAction")}
        order = {item.get("Action"): item for item in self.fragment.iter(f"{WIX}Custom")}
        self.assertEqual(actions.keys(), order.keys())
        for name in ("OpenConnectSidType", "OpenConnectPrivileges", "OpenConnectAccess"):
            install, back = actions[name], actions[f"{name}Back"]
            self.assertEqual((install.get("Execute"), install.get("Return")), ("deferred", "check"))
            self.assertEqual(back.get("Execute"), "rollback")
            self.assertEqual(install.get("ExeCommand"), back.get("ExeCommand"))
            self.assertEqual((order[name].text, order[f"{name}Back"].text), ("$OpenConnectServiceExe=3", "$OpenConnectServiceExe=2"))
            self.assertEqual(order[f"{name}Back"].get("Before"), "DeleteServices")
        for action in actions.values():
            command = action.get("ExeCommand")
            # Windows Installer takes text in braces for its own.
            self.assertNotRegex(command, "[{}]")
            self.assertTrue(command.startswith('"[System64Folder]'), command)
            self.assertEqual(action.get("Impersonate"), "no")
            self.assertLessEqual(len(command), 255)


    def test_the_installer_runs_the_confined_helper_once_and_waits_only_to_stop_it(self):
        actions = {action.get("Id"): action for action in self.fragment.iter(f"{WIX}CustomAction")}
        sequence = self.fragment.find(f".//{WIX}InstallExecuteSequence")
        order = {item.get("Action"): item for item in sequence}
        run, wait = actions["OpenConnectFirstRun"], actions["OpenConnectAwaitStart"]
        self.assertEqual((run.get("Execute"), run.get("Return")), ("deferred", "asyncNoWait"))
        # No argument: with one the helper would look for a session's pipes.
        self.assertEqual(run.get("ExeCommand"), f'"[System64Folder]sc.exe" start {self.values["Service"]}')
        self.assertNotEqual(run.get("Directory"), "OpenConnectDir")
        self.assertEqual((order["OpenConnectFirstRun"].get("After"), order["OpenConnectFirstRun"].text),
                         ("StartServices", "$OpenConnectServiceExe=3"))
        self.assertEqual((wait.get("Execute"), wait.get("Return")), ("deferred", "ignore"))
        self.assertEqual((order["OpenConnectAwaitStart"].get("Before"), order["OpenConnectAwaitStart"].text),
                         ("StopServices", "?OpenConnectServiceExe=3"))


class InstallerSmoke(unittest.TestCase):
    def test_whether_the_helper_has_run(self):
        def answer(state, code):
            return f"        STATE              : 1  {state} \r\n        WIN32_EXIT_CODE    : {code}  (0x0)\r\n"

        self.assertEqual(installer.first_run(answer("STOPPED", 0)), 0)
        self.assertEqual(installer.first_run(answer("STOPPED", 1053)), 1053)
        for state, code in (("STOPPED", 1077), ("START_PENDING", 0), ("RUNNING", 0)):
            with self.subTest(state=state, code=code):
                self.assertIsNone(installer.first_run(answer(state, code)))
        with self.assertRaises(installer.Failure):
            installer.first_run("")

    def test_who_may_write_a_file(self):
        usual = "O:SYG:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;OICIIOID;GA;;;CO)(A;ID;0x1200a9;;;AC)"
        self.assertEqual(installer.other_writers(usual), [])
        self.assertEqual(installer.other_writers(usual + "(A;;0x1301bf;;;AU)"), ["AU"])
        for wrong in ("O:SY", usual + "(D;;FA;;;BU)"):
            with self.subTest(wrong=wrong), self.assertRaises(installer.Failure):
                installer.other_writers(wrong)

    def test_a_services_rights_in_any_order(self):
        text = "\r\nD:(A;;CCLCRCSW;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)\r\n"
        self.assertEqual(installer.service_access(text), installer.HELPER_ACCESS)


# dscl's local directory as files: <store>/Users/<name>/<key>.
DSCL = r"""#!/bin/sh
echo "$*" >> "$STORE/log"
[ "$1" = . ] || exit 64
record="$STORE${3}"
case "$2" in
-read) [ -d "$record" ] || exit 56
  if [ -f "$record/$4" ]; then echo "$4: $(cat "$record/$4")"; else echo "No such key: $4"; fi ;;
-list) for path in "$record"/*; do
    [ ! -f "$path/$4" ] || { value=; read -r value < "$path/$4" || :; echo "${path##*/}   $value"; }
  done ;;
-create) mkdir -p "$record"; [ $# -lt 5 ] || printf %s "$5" > "$record/$4" ;;
*) exit 64 ;;
esac
"""


@unittest.skipIf(os.name == "nt", "the package scripts of macOS")
class MacUser(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.top = Path(directory.name)
        self.store, tools, self.volume = self.top / "store", self.top / "bin", self.top / "volume"
        for path in (self.store / "Users", self.store / "Groups", tools):
            path.mkdir(parents=True)
        for name, text in (("dscl", DSCL), ("chown", "#!/bin/sh\n"), ("id", "#!/bin/sh\nexit 1\n")):
            (tools / name).write_text(text)
            (tools / name).chmod(0o755)
        self.files = self.volume / "Library/PrivilegedHelperTools/mastervpn-openconnect"
        self.files.mkdir(parents=True)
        for name in (*payload.FILES["macos"], payload.RECORD):
            (self.files / name).write_text("")
            (self.files / name).chmod(0o666)
        self.environment = {"PATH": f"{tools}:/usr/bin:/bin", "STORE": str(self.store)}
        self.set("Users/root", UniqueID=0, PrimaryGroupID=0)
        self.set("Groups/wheel", PrimaryGroupID=0)

    def set(self, record, **values):
        path = self.store / record
        path.mkdir(exist_ok=True)
        for key, value in values.items():
            (path / key).write_text(str(value))

    def record(self, kind):
        return {path.name: path.read_text() for path in (self.store / kind / "_mastervpnoc").iterdir()}

    def install(self):
        return subprocess.run(["sh", str(MACOS / "openconnect-scripts/postinstall"), "package", "/", str(self.volume), "/"],
                              env=self.environment, capture_output=True, text=True)

    def installed(self):
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        user, group = self.record("Users"), self.record("Groups")
        self.assertEqual(user["PrimaryGroupID"], group["PrimaryGroupID"])
        return int(user["UniqueID"]), int(group["PrimaryGroupID"])

    def test_the_user_can_do_nothing_and_is_hidden(self):
        self.assertEqual(self.installed(), (499, 499))
        user = self.record("Users")
        self.assertEqual((user["UserShell"], user["NFSHomeDirectory"], user["Password"], user["IsHidden"]),
                         ("/usr/bin/false", "/var/empty", "*", "1"))
        self.assertNotIn("-append", (self.store / "log").read_text())
        self.assertEqual((self.files / "openconnect-helper").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.files / "SOURCE.txt").stat().st_mode & 0o777, 0o644)

    def test_a_second_install_keeps_the_numbers(self):
        self.installed()
        self.set("Users/_other", UniqueID=498)
        self.assertEqual(self.installed(), (499, 499))

    def test_numbers_in_use_are_passed_over(self):
        self.set("Users/_other", UniqueID=499)
        self.set("Groups/_another", PrimaryGroupID=498)
        self.assertEqual(self.installed(), (497, 497))

    def test_an_interrupted_install_is_completed(self):
        self.set("Groups/_mastervpnoc", PrimaryGroupID=480)
        self.assertEqual(self.installed(), (480, 480))
        shutil.rmtree(self.store / "Groups/_mastervpnoc")
        self.assertEqual(self.installed(), (480, 480))
        self.set("Users/_other", UniqueID=480)
        shutil.rmtree(self.store / "Users/_mastervpnoc")
        self.assertEqual(self.installed(), (499, 480))

    def test_a_user_of_that_name_with_rights_is_refused(self):
        for number in (0, 80, 501):
            with self.subTest(number=number):
                self.set("Users/_mastervpnoc", UniqueID=number)
                self.set("Groups/_mastervpnoc", PrimaryGroupID=499)
                self.assertNotEqual(self.install().returncode, 0)
                self.set("Users/_mastervpnoc", UniqueID=499)
                self.set("Groups/_mastervpnoc", PrimaryGroupID=number)
                self.assertNotEqual(self.install().returncode, 0)

    def test_no_free_number_fails(self):
        for number in range(400, 500):
            self.set(f"Users/_{number}", UniqueID=number)
        done = self.install()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no free user number", done.stderr)


if __name__ == "__main__":
    unittest.main()
