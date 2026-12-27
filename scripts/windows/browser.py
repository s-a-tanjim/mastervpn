#!/usr/bin/env python3
"""The "browser" of the web sign-in cases: sign_in_cases.py and anyconnect_cases.py start it as an ordinary user.

    python browser.py HOST [ADDRESS]
    python browser.py --sign-in URL

Looks HOST up as any program would, or takes ADDRESS, and loads the page of the lab's provider over
HTTPS, checked against the computer's trusted roots. With --sign-in it loads URL, the page of
anyconnect-sso-peer.py, and follows it once, to the listener of the VPN client on this computer. It
writes nothing: the exit status is one of OUTCOMES."""
import http.client
import socket
import ssl
import sys
import urllib.parse

CONTENT = b"provider"
OUTCOMES = {0: "loaded", 20: "the name has no answer", 21: "no connection", 22: "not the provider's page",
            23: "the page led nowhere", 24: "nobody took the token"}
LOADED, NO_NAME, NO_CONNECTION, ANOTHER_PAGE, NO_REDIRECT, NOT_TAKEN = OUTCOMES
CALLBACK, CALLBACK_HOST, CALLBACK_PORT = "::1", "localhost", 29786
TIMEOUT = 5


def visit(host, address=None, port=443, context=None):
    try:
        found = [address] if address else [entry[4][0] for entry in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except OSError:
        return NO_NAME
    context = context or ssl.create_default_context()
    outcome = NO_CONNECTION
    for address in found:
        page = http.client.HTTPSConnection(host, port, timeout=TIMEOUT)
        try:
            connection = socket.create_connection((address, port), timeout=TIMEOUT)
        except OSError:
            continue
        try:
            page.sock = context.wrap_socket(connection, server_hostname=host)
            page.request("GET", "/start?code=synthetic")
            answer = page.getresponse()
            if answer.status == 200 and answer.read(len(CONTENT) + 1) == CONTENT:
                return LOADED
            outcome = ANOTHER_PAGE
        except (OSError, http.client.HTTPException):
            outcome = ANOTHER_PAGE
        finally:
            page.close()
            connection.close()
    return outcome


def ask(page, target, host):
    """The status and Location of the answer to a GET; None without an answer."""
    try:
        page.request("GET", target, headers={"Host": host})
        answer = page.getresponse()
        return answer.status, answer.getheader("Location")
    except (OSError, http.client.HTTPException):
        return None
    finally:
        page.close()


def sign_in(url, port=443, context=None, callback_port=CALLBACK_PORT):
    parts = urllib.parse.urlsplit(url)
    answer = ask(http.client.HTTPSConnection(parts.hostname, port, timeout=TIMEOUT, context=context), f"{parts.path}?{parts.query}", parts.hostname)
    if not answer:
        return NO_CONNECTION
    onward = urllib.parse.urlsplit(answer[1] or "")
    if (answer[0], onward.scheme, onward.hostname, onward.port) != (302, "http", CALLBACK_HOST, CALLBACK_PORT):
        return NO_REDIRECT
    taken = ask(http.client.HTTPConnection(CALLBACK, callback_port, timeout=TIMEOUT), f"{onward.path}?{onward.query}", onward.netloc)
    return LOADED if taken and taken[0] == 302 else NOT_TAKEN


if __name__ == "__main__":
    sys.exit(sign_in(sys.argv[2]) if sys.argv[1] == "--sign-in" else visit(*sys.argv[1:]))
