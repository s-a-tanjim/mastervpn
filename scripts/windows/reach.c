/* Tries addresses as the account it was started with, for anyconnect_cases.py;
 * reach.py compiles it and reads its answer.
 *
 *     reach.exe tcp:ADDRESS:PORT|udp:ADDRESS:PORT ...
 *
 * A TCP target is reached when it takes a connection, a UDP target, which must
 * be a DNS server or send back what it gets, when it answers a query.
 *
 * It must start under the token of a confined service, which may have neither a
 * desktop nor a console and may write to almost nothing. So it needs only
 * kernel32, ws2_32 and the C runtime, and writes nothing: the exit status is
 * STARTED plus a bit for each target reached, the first one the lowest. */
#include <winsock2.h>
#include <ws2tcpip.h>

#include <stdbool.h>
#include <string.h>

enum { MISUSED = 2, NO_SOCKETS = 3, STARTED = 0x100, MOST = 8, SECONDS = 4 };

static const char query[] = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
			    "\x05probe\x0amastervpn\x04test\x00\x00\x01\x00\x01";

/* The address in `text`, which is cut apart; NULL if it is not a target. */
static struct addrinfo *target(char *text)
{
	struct addrinfo wanted = { .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV }, *found;
	char *address = text + 4, *port;

	if (strncmp(text, "tcp:", 4) == 0)
		wanted.ai_socktype = SOCK_STREAM;
	else if (strncmp(text, "udp:", 4) == 0)
		wanted.ai_socktype = SOCK_DGRAM;
	else
		return NULL;
	port = strrchr(address, ':');
	if (!port)
		return NULL;
	*port++ = '\0';
	return getaddrinfo(address, port, &wanted, &found) == 0 ? found : NULL;
}

/* Whether the socket becomes readable, or else writable, in time. */
static bool ready(SOCKET probe, bool readable)
{
	struct timeval limit = { .tv_sec = SECONDS };
	fd_set awaited, failed;

	FD_ZERO(&awaited);
	FD_ZERO(&failed);
	FD_SET(probe, &awaited);
	FD_SET(probe, &failed);
	return select((int)probe + 1, readable ? &awaited : NULL, readable ? NULL : &awaited, &failed, &limit) > 0 &&
	       FD_ISSET(probe, &awaited);
}

static bool connects(SOCKET probe, const struct addrinfo *to)
{
	u_long nonblocking = 1;
	int error = 0;
	socklen_t size = sizeof(error);

	if (ioctlsocket(probe, FIONBIO, &nonblocking) != 0)
		return false;
	if (connect(probe, to->ai_addr, (socklen_t)to->ai_addrlen) == 0)
		return true;
	return WSAGetLastError() == WSAEWOULDBLOCK && ready(probe, false) &&
	       getsockopt(probe, SOL_SOCKET, SO_ERROR, (char *)&error, &size) == 0 && error == 0;
}

static bool answers(SOCKET probe)
{
	const int length = sizeof(query) - 1;
	char answer[512];

	return send(probe, query, length, 0) == length && ready(probe, true) && recv(probe, answer, sizeof(answer), 0) >= 2 &&
	       memcmp(answer, query, 2) == 0;
}

static bool reached(const struct addrinfo *to)
{
	SOCKET probe = socket(to->ai_family, to->ai_socktype, 0);
	bool result;

	if (probe == INVALID_SOCKET)
		return false;
	result = connects(probe, to) && (to->ai_socktype == SOCK_STREAM || answers(probe));
	closesocket(probe);
	return result;
}

int main(int count, char **arguments)
{
	WSADATA library;
	int status = STARTED;

	if (count < 2 || count - 1 > MOST)
		return MISUSED;
	if (WSAStartup(MAKEWORD(2, 2), &library) != 0)
		return NO_SOCKETS;
	for (int at = 1; at < count; at++) {
		struct addrinfo *to = target(arguments[at]);

		if (!to)
			return MISUSED;
		if (reached(to))
			status |= 1 << (at - 1);
		freeaddrinfo(to);
	}
	return status;
}
