"""Drives a page over Chrome's DevTools protocol, as far as smoke.py needs it: a WebSocket client and the
clicks and keys of a user. Elements are named as in tests/ui: by CSS and their accessible name."""
import base64
import hashlib
import json
import os
import socket
import struct
import time
import urllib.request

ACCEPT_SUFFIX = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TEXT, BINARY, CLOSE, PING, PONG = 1, 2, 8, 9, 10
MOST = 64 * 1024 * 1024
POLL = 0.1

# Everything the page is asked goes through these. `locate` gives the elements that can be seen.
LOCATE = r"""
const seen = (item) => item.checkVisibility({ visibilityProperty: true, opacityProperty: true })
  && item.getBoundingClientRect().width > 0;
const words = (item) => (item?.textContent ?? "").replace(/\s+/g, " ").trim();
const named = (item) => item.getAttribute("aria-label")
  ?? (words(document.getElementById(item.getAttribute("aria-labelledby")))
    || words(item.labels?.[0]) || words(item));
const locate = ({ css, name, within }) => {
  const scopes = within ? locate(within) : [document];
  return scopes.flatMap((scope) => [...scope.querySelectorAll(css)])
    .filter((item) => seen(item) && (name == null || named(item) === name));
};
"""
# Where to click, once nothing covers or disables the one element.
POINT = """(target) => {
  const found = locate(target);
  if (found.length !== 1) return { why: `${found.length} of them` };
  const [item] = found;
  if (item.matches(":disabled")) return { why: "disabled" };
  item.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
  const box = item.getBoundingClientRect();
  const x = box.x + box.width / 2, y = box.y + box.height / 2;
  const top = document.elementFromPoint(x, y);
  if (!top || !(item.contains(top) || top.contains(item))) return { why: `covered by ${top?.tagName}` };
  return { x, y };
}"""
CHOOSE = """(target, value) => {
  const [item] = locate(target);
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(item, value);
  item.dispatchEvent(new Event("change", { bubbles: true }));
  return item.value;
}"""


class PageError(Exception):
    """The page, or the way to it, did not do what was asked."""


class WebSocket:
    """A client's end, for messages of text. DevTools refuses clients that send an Origin unless told
    otherwise, so this sends none."""

    def __init__(self, host, port, path, timeout=30):
        self.socket = socket.create_connection((host, port), timeout=timeout)
        self.buffer = b""
        try:
            key = base64.b64encode(os.urandom(16)).decode()
            self.socket.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                 f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            while b"\r\n\r\n" not in self.buffer:
                self._more()
            head, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
            status, *lines = head.decode("latin-1").split("\r\n")
            headers = {name.strip().lower(): value.strip() for name, _, value in (line.partition(":") for line in lines)}
            accept = base64.b64encode(hashlib.sha1((key + ACCEPT_SUFFIX).encode()).digest()).decode()
            if status.split(" ")[1:2] != ["101"] or headers.get("sec-websocket-accept") != accept:
                raise PageError(f"DevTools refused the connection: {status}")
        except BaseException:
            self.socket.close()
            raise

    def _more(self):
        data = self.socket.recv(65536)
        if not data:
            raise PageError("DevTools closed the connection: the page or its app is gone.")
        self.buffer += data

    def _take(self, count):
        while len(self.buffer) < count:
            self._more()
        taken, self.buffer = self.buffer[:count], self.buffer[count:]
        return taken

    def _send(self, opcode, payload):
        mask = os.urandom(4)
        length = len(payload)
        if length < 126:
            size = struct.pack("!B", 0x80 | length)
        elif length < 65536:
            size = struct.pack("!BH", 0x80 | 126, length)
        else:
            size = struct.pack("!BQ", 0x80 | 127, length)
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        self.socket.sendall(struct.pack("!B", 0x80 | opcode) + size + mask + masked)

    def send(self, text):
        self._send(TEXT, text.encode())

    def receive(self, timeout):
        """The next message; TimeoutError when none came."""
        deadline, message = time.monotonic() + timeout, b""
        while True:
            self.socket.settimeout(max(0.01, deadline - time.monotonic()))
            first, second = self._take(2)
            length = second & 0x7F
            if length > 125:
                length = int.from_bytes(self._take(2 if length == 126 else 8), "big")
            if second & 0x80 or length + len(message) > MOST:
                raise PageError("DevTools sent a frame that no server may send.")
            payload, opcode = self._take(length), first & 0x0F
            if opcode == PING:
                self._send(PONG, payload)
            elif opcode == CLOSE:
                raise PageError("DevTools closed the connection: the page or its app is gone.")
            elif opcode != PONG:
                message += payload
                if first & 0x80:
                    return message.decode()

    def close(self):
        self.socket.close()


def pages(port):
    """What DevTools can attach to at the port of this computer."""
    # A proxy of the environment has no business here.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"http://127.0.0.1:{port}/json/list", timeout=10) as answer:
        return [target for target in json.load(answer) if target.get("type") == "page"]


def target(css, name=None, within=None):
    return {"css": css, "name": name, "within": within}


def describe(wanted):
    text = wanted["css"] + (f" named {wanted['name']!r}" if wanted["name"] is not None else "")
    return text + (f" in {describe(wanted['within'])}" if wanted["within"] else "")


class Page:
    def __init__(self, port, path):
        self.web, self.calls = WebSocket("127.0.0.1", port, path), 0

    @classmethod
    def attach(cls, port, wanted=lambda page: True):
        for page in pages(port):
            if wanted(page):
                # The address in it is DevTools' own, on the other side of an adb forward.
                return cls(port, "/devtools/page/" + page["id"])
        raise PageError("DevTools has no such page.")

    def close(self):
        self.web.close()

    def call(self, method, timeout=30, **parameters):
        self.calls += 1
        self.web.send(json.dumps({"id": self.calls, "method": method, "params": parameters}))
        deadline = time.monotonic() + timeout
        while True:
            try:
                answer = json.loads(self.web.receive(max(0.01, deadline - time.monotonic())))
            except TimeoutError:
                raise PageError(f"The page did not answer {method} within {timeout} s.") from None
            # Anything else is an event, or the late answer to a call that was given up.
            if answer.get("id") == self.calls:
                if "error" in answer:
                    raise PageError(f"{method}: {answer['error'].get('message')}")
                return answer["result"]

    def evaluate(self, function, *arguments, timeout=30):
        """The value of a JavaScript function for these arguments, awaited if it is a promise."""
        given = ", ".join(json.dumps(argument) for argument in arguments)
        result = self.call("Runtime.evaluate", timeout, expression=f"(() => {{ {LOCATE} return ({function})({given}); }})()",
                           awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in result:
            thrown = result["exceptionDetails"].get("exception", {})
            raise PageError(f"The page threw {thrown.get('description') or thrown.get('value')}")
        return result["result"].get("value")

    def count(self, css, name=None, within=None):
        return self.evaluate("(target) => locate(target).length", target(css, name, within))

    def text(self, css, name=None, within=None):
        """The words of the first such element that can be seen, or None."""
        return self.evaluate("(target) => { const [item] = locate(target); return item ? words(item) : null; }", target(css, name, within))

    def wait(self, css, name=None, within=None, gone=False, timeout=15):
        deadline = time.monotonic() + timeout
        while bool(self.count(css, name, within)) == gone:
            if time.monotonic() > deadline:
                raise PageError(f"{describe(target(css, name, within))} {'stayed' if gone else 'did not appear'} for {timeout} s.")
            time.sleep(POLL)

    def click(self, css, name=None, within=None, timeout=15):
        """As a user does: at the middle of the element, once it holds still, is enabled and on top."""
        wanted = target(css, name, within)
        deadline, last = time.monotonic() + timeout, None
        while True:
            point = self.evaluate(POINT, wanted)
            if "x" in point and point == last:
                break
            if time.monotonic() > deadline:
                raise PageError(f"{describe(wanted)} could not be clicked: {point.get('why', 'it keeps moving')}.")
            last = point
            time.sleep(POLL)
        # A finger, not a mouse: the press of a mouse takes the focus from a field at once, the keyboard
        # goes, and the element has moved away before the release. A tap's click goes to what was touched.
        for kind, points in (("touchStart", [{"x": point["x"], "y": point["y"]}]), ("touchEnd", [])):
            self.call("Input.dispatchTouchEvent", type=kind, touchPoints=points)

    def fill(self, css, text, name=None, within=None, timeout=5):
        wanted = target(css, name, within)
        self.wait(css, name, within)
        deadline = time.monotonic() + timeout
        # The app gives some fields the focus itself. The keyboard then moves the page, and a tap can miss.
        while not self.has_focus(wanted):
            if time.monotonic() > deadline:
                raise PageError(f"{describe(wanted)} did not take the focus.")
            self.click(css, name, within)
            # A tap's click, and with it the focus, comes a moment after the finger has left.
            tapped = time.monotonic() + 1
            while not self.has_focus(wanted) and time.monotonic() < tapped:
                time.sleep(POLL)
        deadline = time.monotonic() + timeout
        while True:
            # A keyboard marks the word at the click as being composed, and new text replaces that word
            # instead of the selection. This takes the mark, and the word with it. The keyboard works
            # beside the page and may mark a word again before the text is there: then once more.
            self.call("Input.imeSetComposition", text="", selectionStart=0, selectionEnd=0)
            self.evaluate("() => document.activeElement.select()")
            self.call("Input.insertText", text=text)
            if self.evaluate("() => document.activeElement.value") == text:
                return
            if time.monotonic() > deadline:
                # Without the text: it can be a profile.
                raise PageError(f"{describe(target(css, name, within))} did not take the text.")
            time.sleep(POLL)

    def has_focus(self, wanted):
        return self.evaluate("(target) => locate(target).includes(document.activeElement)", wanted)

    def press_enter(self):
        for kind in ("keyDown", "keyUp"):
            extra = {"text": "\r"} if kind == "keyDown" else {}
            self.call("Input.dispatchKeyEvent", type=kind, key="Enter", code="Enter", windowsVirtualKeyCode=13, **extra)

    def choose(self, css, value, name=None, within=None):
        self.wait(css, name, within)
        if self.evaluate(CHOOSE, target(css, name, within), value) != value:
            raise PageError(f"{describe(target(css, name, within))} has no choice {value!r}.")

    def screenshot(self):
        """A PNG of the page, without what is typed into large fields: a pasted profile has a key."""
        self.evaluate("() => { for (const item of document.querySelectorAll('textarea')) item.style.visibility = 'hidden'; }")
        return base64.b64decode(self.call("Page.captureScreenshot", format="png")["data"])
