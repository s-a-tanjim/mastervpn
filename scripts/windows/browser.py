#!/usr/bin/env python3
"""The "browser" of the web sign-in cases: sign_in_cases.py starts it as an ordinary user.

    python browser.py HOST [ADDRESS]

Looks HOST up as any program would, or takes ADDRESS, and loads the page of the lab's provider over
HTTPS, checked against the computer's trusted roots. It writes nothing: the exit status is one of OUTCOMES."""
import http.client
import socket
import ssl
import sys

CONTENT = b"provider"
OUTCOMES = {0: "loaded", 20: "the name has no answer", 21: "no connection", 22: "not the provider's page"}
LOADED, NO_NAME, NO_CONNECTION, ANOTHER_PAGE = OUTCOMES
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


if __name__ == "__main__":
    sys.exit(visit(*sys.argv[1:]))
