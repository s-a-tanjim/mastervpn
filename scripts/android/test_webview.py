#!/usr/bin/env python3
"""Checks of what drives the app's window: webview.py's WebSocket against a server that misbehaves, and, in
the Chromium that `npx playwright install chromium` left, the clicks and phone_app.py on the built window
(`npm run build`) with test_bridge.js behind it. Without that Chromium or window those are skipped."""
import base64
import contextlib
import functools
import hashlib
import http.server
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import webview
from phone_app import DIALOG, STATUS, PhoneApp
from webview import Page, PageError, WebSocket, target

BUILT = HERE.parents[1] / "apps/desktop/dist"
PROFILE = "[Interface]\nPrivateKey = test\nAddress = 198.51.100.2/32\n\n[Peer]\nPublicKey = test\nEndpoint = 10.0.2.2:51820\n"


def chromium():
    """Playwright's own, never the user's browser."""
    given = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE")
    if given:
        return given
    cache = Path(os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or Path.home() / ".cache/ms-playwright")
    return next(iter(sorted(cache.glob("chromium_headless_shell-*/*/chrome-headless-shell"), reverse=True)), None)


def frame(payload, opcode=webview.TEXT, last=True):
    size = bytes([len(payload)]) if len(payload) < 126 else struct.pack("!BH", 126, len(payload))
    return bytes([(0x80 if last else 0) | opcode]) + size + payload


class Sockets(unittest.TestCase):
    def connect(self, serve, accept=True):
        """A client of a server that shakes hands and then runs `serve` with its end."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        self.request = b""

        def answer():
            connection, _ = listener.accept()
            with connection:
                while b"\r\n\r\n" not in self.request:
                    self.request += connection.recv(4096)
                key = re.search(rb"Sec-WebSocket-Key: (\S+)", self.request)[1].decode()
                proof = base64.b64encode(hashlib.sha1((key + webview.ACCEPT_SUFFIX).encode()).digest()).decode()
                connection.sendall(f"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {proof if accept else 'other'}\r\n\r\n".encode())
                serve(connection)
        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        client = WebSocket("127.0.0.1", listener.getsockname()[1], "/devtools/page/1", timeout=5)
        self.addCleanup(client.close)
        return client

    def test_a_message_may_come_in_parts_with_a_ping_between(self):
        answers = []

        def serve(connection):
            connection.sendall(frame(b"one ", last=False) + frame(b"hello", webview.PING) + frame(b"two", 0) + frame(b"x" * 300))
            answers.append(connection.recv(4096))
        client = self.connect(serve)
        self.assertEqual(client.receive(5), "one two")
        self.assertEqual(client.receive(5), "x" * 300)
        self.assertNotIn(b"Origin", self.request)
        self.wait_for(answers)
        first, second = answers[0][:2]
        mask, payload = answers[0][2:6], answers[0][6:]
        self.assertEqual((first, second), (0x80 | webview.PONG, 0x80 | 5))
        self.assertEqual(bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload)), b"hello")

    def wait_for(self, items):
        deadline = time.monotonic() + 5
        while not items and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(items)

    def test_the_end_of_the_page_is_told(self):
        for ending in (b"", frame(b"", webview.CLOSE)):
            client = self.connect(lambda connection, ending=ending: connection.sendall(ending))
            with self.assertRaisesRegex(PageError, "is gone"):
                client.receive(5)

    def test_silence_ends_in_time(self):
        client = self.connect(lambda connection: connection.recv(1))
        with self.assertRaises(TimeoutError):
            client.receive(0.1)
        client.close()

    def test_a_server_that_is_no_websocket_is_refused(self):
        with self.assertRaisesRegex(PageError, "refused"):
            self.connect(lambda connection: None, accept=False)


class QuietFiles(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *arguments):
        pass


@unittest.skipUnless(chromium(), "Playwright's Chromium is not installed")
class Browser(unittest.TestCase):
    """One browser, started and stopped by its process ID, with a profile of its own; a new page for each test."""

    @classmethod
    def setUpClass(cls):
        with contextlib.ExitStack() as stack:
            cls.folder = stack.enter_context(tempfile.TemporaryDirectory(ignore_cleanup_errors=True))
            # Without a sandbox, which a CI runner does not allow; it opens nothing but the pages here.
            cls.process = subprocess.Popen([chromium(), "--headless", "--no-sandbox", "--remote-debugging-port=0", f"--user-data-dir={cls.folder}",
                                            "--no-first-run", "--disable-background-networking", "about:blank"],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            stack.callback(cls.stop_browser)
            told = Path(cls.folder, "DevToolsActivePort")
            deadline = time.monotonic() + 30
            while not (told.exists() and "\n" in told.read_text()):
                if time.monotonic() > deadline or cls.process.poll() is not None:
                    raise RuntimeError("Chromium did not start.")
                time.sleep(0.1)
            cls.port = int(told.read_text().split("\n")[0])
            cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(QuietFiles, directory=str(BUILT)))
            threading.Thread(target=cls.server.serve_forever, daemon=True).start()
            stack.callback(cls.server.server_close)
            stack.callback(cls.server.shutdown)
            cls.addClassCleanup(stack.pop_all().close)

    @classmethod
    def stop_browser(cls):
        """The browser is the leader of a process group of its own, which its helpers are in."""
        with contextlib.suppress(ProcessLookupError):
            os.killpg(cls.process.pid, signal.SIGTERM)
        try:
            cls.process.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(cls.process.pid, signal.SIGKILL)
            cls.process.wait()

    def open(self, url, before=None):
        page = Page.attach(self.port)
        self.addCleanup(page.close)
        page.call("Page.enable")
        page.call("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=2, mobile=True)
        if before:
            script = page.call("Page.addScriptToEvaluateOnNewDocument", source=before)["identifier"]
            self.addCleanup(page.call, "Page.removeScriptToEvaluateOnNewDocument", identifier=script)
        page.call("Page.navigate", url=url)
        return page


class Clicks(Browser):
    def body(self, html):
        page = self.open("about:blank")
        page.wait("body")
        page.evaluate("(html) => { document.body.innerHTML = html; }", html)
        return page

    def test_values_promises_and_errors_come_back(self):
        page = self.open("about:blank")
        self.assertEqual(page.evaluate("async (a, b) => ({ sum: a + b })", 1, 2), {"sum": 3})
        self.assertIsNone(page.evaluate("() => undefined"))
        for thrown in ('() => { throw new Error("broken") }', '() => Promise.reject("broken")'):
            with self.assertRaisesRegex(PageError, "broken"):
                page.evaluate(thrown)
        with self.assertRaisesRegex(PageError, "did not answer"):
            page.evaluate("() => new Promise(() => {})", timeout=0.3)
        self.assertEqual(page.evaluate("() => 'still there'"), "still there")

    def test_elements_are_found_by_what_a_user_reads(self):
        page = self.body("""<label for=a>Name</label><input id=a><button hidden>Save</button><button>  Save
            it </button><section aria-labelledby=t><h2 id=t>Second</h2><button aria-label=Close>x</button></section>""")
        for css, name, count in (("input", "Name", 1), ("button", "Save", 0), ("button", "Save it", 1), ("button", "Close", 1), ("button", None, 2)):
            self.assertEqual(page.count(css, name), count, (css, name))
        self.assertEqual(page.count("button", within=target("section", "Second")), 1)
        self.assertEqual(page.count("button", within=target("section", "Third")), 0)
        self.assertEqual(page.text("h2"), "Second")
        self.assertIsNone(page.text("h3"))

    def test_a_click_waits_until_a_user_could(self):
        page = self.body("""<div style="height: 3000px"></div><button disabled>Go</button>""")
        page.evaluate("""() => {
          const button = document.querySelector("button");
          button.onclick = (event) => { window.trusted = event.isTrusted; };
          setTimeout(() => { button.disabled = false; }, 400);
        }""")
        with self.assertRaisesRegex(PageError, "disabled"):
            page.click("button", "Go", timeout=0.1)
        page.click("button", "Go")
        self.assertIs(page.evaluate("() => window.trusted"), True)

    def test_what_is_covered_or_ambiguous_is_not_clicked(self):
        page = self.body("""<button>One</button><button>Two</button><button>Two</button><div style="position: fixed; inset: 0"></div>""")
        for name, why in (("One", "covered by DIV"), ("Two", "2 of them"), ("Three", "0 of them")):
            with self.assertRaisesRegex(PageError, why):
                page.click("button", name, timeout=0.2)

    def test_typing_choosing_and_enter(self):
        page = self.body("""<textarea aria-label=Text>old</textarea><form onsubmit="window.sent = true; return false"><input aria-label=Line></form>
            <select aria-label=Pick onchange="window.picked = this.value"><option value=a>A<option value=b>B</select>""")
        page.fill("textarea", PROFILE, "Text")
        self.assertEqual(page.evaluate("() => document.querySelector('textarea').value"), PROFILE)
        page.fill("input", "word", "Line")
        page.press_enter()
        page.choose("select", "b", "Pick")
        self.assertEqual(page.evaluate("() => [window.sent, window.picked]"), [True, "b"])
        with self.assertRaisesRegex(PageError, "no choice 'c'"):
            page.choose("select", "c", "Pick")

    def test_a_word_that_the_keyboard_composes_is_replaced_too(self):
        """Marked before the field is filled, and once more just before the text is there."""
        page = self.body("<input aria-label=Line value='Pasted profile'>")
        send, late = page.call, [True]

        def compose():
            send("Input.imeSetComposition", text="profile", selectionStart=7, selectionEnd=7, replacementStart=7, replacementEnd=14)

        def call(method, *arguments, **parameters):
            if method == "Input.insertText" and late:
                late.pop()
                page.evaluate("() => { document.querySelector('input').value = 'Pasted profile'; }")
                compose()
            return send(method, *arguments, **parameters)

        page.click("input", "Line")
        compose()
        with mock.patch.object(page, "call", call):
            page.fill("input", "Smoke test", "Line")
        self.assertEqual((page.evaluate("() => document.querySelector('input').value"), late), ("Smoke test", []))

    def test_a_field_that_changes_the_text_is_told(self):
        page = self.body("<input aria-label=Line maxlength=3>")
        with self.assertRaisesRegex(PageError, "did not take the text"):
            page.fill("input", "word", "Line", timeout=0.3)

    def test_a_screenshot_has_no_pasted_text(self):
        page = self.body("<textarea>PrivateKey</textarea>")
        self.assertTrue(page.screenshot().startswith(b"\x89PNG"))
        self.assertEqual(page.count("textarea"), 0)


@unittest.skipUnless((BUILT / "index.html").exists(), "The window is not built: npm run build")
class Window(Browser):
    """The real window, with the app behind it played by test_bridge.js."""

    def start(self):
        address = f"http://127.0.0.1:{self.server.server_port}/"
        self.page = self.open(address, (HERE / "test_bridge.js").read_text())
        self.page.wait("h1")
        self.addCleanup(self.page.evaluate, "() => localStorage.clear()")
        app = PhoneApp(self.page)
        self.assertEqual(app.wait_drawn(), "Overview")
        return app

    def smoke(self, expression):
        return self.page.evaluate(f"() => window.__SMOKE__.{expression}")

    def test_a_profile_is_pasted_connected_and_disconnected(self):
        app = self.start()
        profile = app.import_profile(PROFILE, "Smoke test")
        self.assertEqual(self.smoke("previews"), [PROFILE])
        self.assertEqual(self.smoke("profiles.map(({ id, name }) => [id, name])"), [[profile, "Smoke test"]])
        app.connect("Smoke test")
        app.wait_phase(("connected",), 5)
        self.assertEqual(app.wait_shown("connected", "enforcing"), "Connected")
        [sent] = self.smoke("connections")
        self.assertEqual((sent["destinations"], sent["domains"], sent["allowLan"]), (None, None, False))
        app.disconnect()
        app.wait_phase(("disconnected",), 5)
        app.wait_shown("disconnected", "off")
        app.delete_profile(profile)
        self.assertEqual(self.smoke("profiles"), [])

    def test_a_name_is_routed_and_the_map_removed(self):
        app = self.start()
        app.import_profile(PROFILE, "Smoke test")
        self.assertFalse(app.has_routing_map())
        app.route_name("peer.smoke.example")
        self.assertTrue(app.has_routing_map())
        app.connect("Smoke test", "map")
        [sent] = self.smoke("connections")
        self.assertEqual((sent["destinations"], sent["domains"]["tunnel"], sent["domains"]["direct"]), ([], ["peer.smoke.example"], []))
        app.end_session()
        app.wait_shown("disconnected", "off")
        app.remove_routing_map()
        self.assertFalse(app.has_routing_map())

    def test_a_refusal_and_a_failure_are_told(self):
        app = self.start()
        app.import_profile(PROFILE, "Smoke test")
        self.page.evaluate("() => { window.__SMOKE__.refuses = 'The controller is busy.'; }")
        with self.assertRaisesRegex(PageError, "The controller is busy"):
            app.connect("Smoke test", timeout=3)
        self.page.click("button", "Cancel", within=target(DIALOG))
        self.page.evaluate("() => Object.assign(window.__SMOKE__.session, { phase: 'failed', failure: 'privateDns', id: crypto.randomUUID() })")
        with self.assertRaisesRegex(PageError, "failed: privateDns, protection off"):
            app.wait_phase(("connected",), 5)
        self.page.wait(f'{STATUS}[data-phase="failed"]')
        app.clear_failure()
        app.wait_shown("disconnected", "off")


if __name__ == "__main__":
    unittest.main()
