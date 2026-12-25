"""MasterVPN's window on a phone, driven as a user does. The names are those of tests/ui/phone.spec.ts."""
import time

from webview import PageError, target

STATUS = 'section[aria-label="Connection status"]'
DIALOG = "dialog[open]"
MAP = 'section[aria-label="Routing map"]'
FALLBACK = ".routing-fallback"
RULE = f".routing-rule:not({FALLBACK})"
OPEN_RULE = f"{RULE}[data-open]"
SHEET = "Toggle Sidebar"
LABELS = {"connected": "Connected", "reconnecting": "Reconnecting", "disconnected": "Disconnected", "failed": "Connection failed"}
# The controller answers a second Connect only half a second after the first.
CONNECT_PAUSE = 1


class PhoneApp:
    def __init__(self, page):
        self.page = page

    def invoke(self, command, **arguments):
        """One of the app's own commands, as its window sends them."""
        return self.page.evaluate("(command, input) => window.__TAURI_INTERNALS__.invoke(command, input)", command, arguments)

    def status(self):
        """The controller's connection snapshot."""
        status = self.invoke("runtime_status")
        if not status["controllerReachable"] or not status["connection"]:
            raise PageError("The app says that its controller is not running.")
        return status["connection"]

    def wait_drawn(self, timeout=30):
        """Until the app has drawn a page and has heard from its controller."""
        self.page.wait("h1", timeout=timeout)
        deadline = time.monotonic() + timeout
        while not self.invoke("runtime_status")["controllerReachable"]:
            if time.monotonic() > deadline:
                raise PageError("The app did not reach its controller.")
            time.sleep(0.5)
        return self.page.text("h1")

    def visit(self, name):
        """On a narrow screen the navigation is a sheet; on a tablet it is always there."""
        entry = {"css": 'nav[aria-label="Main navigation"] button', "name": name}
        if self.page.text("h1") != name:
            if not self.page.count(**entry):
                self.page.click("button", SHEET)
            self.page.click(**entry)
        self.page.wait("h1", name)
        self.page.wait('[role="dialog"]', "Sidebar", gone=True)

    def import_profile(self, text, name):
        """Pastes a profile by hand and saves it. Returns its ID."""
        self.visit("Connections")
        # The device's clipboard is its user's: the app is told that it cannot be read, as some WebViews tell it.
        self.page.evaluate("""() => Object.defineProperty(navigator, "clipboard", { configurable: true,
          value: { readText: () => Promise.reject(new Error("Not allowed")) } })""")
        self.page.click("button", "Import profile" if self.invoke("list_profiles") else "Import your first profile")
        self.page.click("button", "Paste", within=target(DIALOG))
        self.page.fill("textarea", text, "Configuration text", within=target(DIALOG))
        self.page.click("button", "Continue", within=target(DIALOG))
        review = target(DIALOG, "Review your connection")
        self.page.wait(**review)
        self.page.fill("input", name, "Connection name", within=review)
        self.page.click("button", "Save connection", within=review)
        self.page.wait(DIALOG, gone=True)
        for profile in self.invoke("list_profiles"):
            if profile["name"] == name:
                return profile["id"]
        raise PageError("The app did not keep the profile.")

    def delete_profile(self, profile):
        self.invoke("delete_profile", id=profile)

    def has_routing_map(self):
        self.visit("Routing")
        self.page.wait(MAP)
        return self.page.count("button", "Remove saved map") > 0

    def route_name(self, name):
        """A saved map that sends one name through the tunnel and leaves everything else outside."""
        self.visit("Routing")
        inside = target(MAP)
        self.page.click("button", "Add destination", within=inside)
        self.page.fill("input", name, "Networks, names and groups", within=inside)
        self.page.press_enter()
        self.page.click('[role="radio"]', "Tunnel", within=target(OPEN_RULE))
        # A new map also has a rule for the networks of the profile: here everything.
        self.page.click(f"{RULE}:not([data-open]) .routing-node-face")
        self.page.click("button", "Remove destination", within=target(OPEN_RULE))
        self.page.click(f"{FALLBACK} .routing-node-face")
        self.page.click('[role="radio"]', "Direct", within=target(FALLBACK))
        self.page.click("button", "Save routing", within=inside)
        self.page.wait("button", "Remove saved map", within=inside)

    def remove_routing_map(self):
        self.visit("Routing")
        self.page.click("button", "Remove saved map")
        self.page.wait("button", "Remove saved map", gone=True)

    def connect(self, name, traffic="profile", timeout=30):
        """`traffic`: "profile" for what the profile carries, "map" for the saved routing map."""
        self.visit("Overview")
        time.sleep(CONNECT_PAUSE)
        self.page.click("button", "Connect", within=target(STATUS))
        dialog = target(DIALOG, f"Connect {name}")
        self.page.choose("select", traffic, "Traffic to protect", within=dialog)
        self.page.click("button", "Connect", within=dialog)
        # It stays open, with the reason, when the connection is refused.
        try:
            self.page.wait(**dialog, gone=True, timeout=timeout)
        except PageError:
            reason = self.page.text('[role="alert"]', within=dialog)
            raise PageError(f"The app did not start the connection: {reason or 'it gave no reason'}") from None

    def disconnect(self):
        self.visit("Overview")
        self.page.click("button", "Disconnect", within=target(STATUS))

    def clear_failure(self):
        """After an attempt that left nothing behind."""
        self.visit("Overview")
        self.page.click("button", "Clear failed attempt", within=target(STATUS))

    def end_session(self):
        """Whatever the window shows, for the cleanup."""
        session = self.status()["session"]
        if session:
            self.invoke("disconnect_session", sessionId=session["id"])

    def wait_phase(self, phases, timeout, watch=lambda status: None):
        """The controller's snapshot once it is in one of `phases`; `watch` sees every one before."""
        deadline = time.monotonic() + timeout
        while True:
            status = self.status()
            if status["phase"] in phases:
                return status
            watch(status)
            if status["phase"] == "failed":
                raise PageError(f"The session failed: {status['failure']}, protection {status['protection']}.")
            if time.monotonic() > deadline:
                raise PageError(f"Still {status['phase']} after {timeout} s, not {' or '.join(phases)}. Last failure: {status['failure']}.")
            time.sleep(1)

    def wait_shown(self, phase, protection, timeout=15):
        """Until the window shows this too."""
        self.page.wait(f'{STATUS}[data-phase="{phase}"][data-protection="{protection}"]', timeout=timeout)
        label = self.page.text("#connection-status")
        if label != LABELS[phase]:
            raise PageError(f"The window says {label!r} of a session that is {phase}.")
        return label
