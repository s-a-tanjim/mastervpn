/* macOS, and Linux for tests. The service (or a test) starts the helper as its
 * own user with the channel in descriptors 3 and 4. */
#include "platform.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define CONTROL 3
#define PACKETS 4
/* Room for a burst of packets; the default of macOS holds one or two. */
#define PACKET_BUFFER (256 * 1024)

bool control_read(void *buffer, size_t size)
{
	unsigned char *at = buffer;

	while (size) {
		ssize_t got = read(CONTROL, at, size);

		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			return false;
		at += got;
		size -= (size_t)got;
	}
	return true;
}

bool control_write(const void *buffer, size_t size)
{
	const unsigned char *at = buffer;

	while (size) {
		ssize_t put = write(CONTROL, at, size);

		if (put < 0 && errno == EINTR)
			continue;
		if (put <= 0)
			return false;
		at += put;
		size -= (size_t)put;
	}
	return true;
}

packet_handle packet_channel(void)
{
	return PACKETS;
}

static bool limit(int resource)
{
	const struct rlimit none = { 0, 0 };

	return setrlimit(resource, &none) == 0;
}

bool platform_confine(void)
{
	/* No core file, no child process, and no file written: a write to one
	 * fails, while sockets are not affected. */
	return getuid() != 0 && geteuid() != 0 && getgid() != 0 && getegid() != 0 &&
	       limit(RLIMIT_CORE) && limit(RLIMIT_NPROC) && limit(RLIMIT_FSIZE) && chdir("/") == 0;
}

static void *run_thread(void *watch)
{
	(*(void (**)(void))watch)();
	return NULL;
}

bool platform_start_thread(void (*watch)(void))
{
	/* A function pointer cannot be passed as `void *` itself. */
	static void (*started)(void);
	pthread_t thread;

	started = watch;
	return pthread_create(&thread, NULL, run_thread, &started) == 0 && pthread_detach(thread) == 0;
}

void platform_sleep(unsigned seconds)
{
	while (seconds)
		seconds = sleep(seconds);
}

bool platform_command(intptr_t command_socket, char command)
{
	return write((int)command_socket, &command, 1) == 1;
}

bool platform_bind(int socket, bool ipv6, uint32_t interface_index)
{
#if defined(__APPLE__)
	return setsockopt(socket, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP, ipv6 ? IPV6_BOUND_IF : IP_BOUND_IF,
			  &interface_index, sizeof(interface_index)) == 0;
#elif defined(__linux__)
	/* Needs no privilege, unlike SO_BINDTODEVICE, but only prefers the
	 * interface: enough for tests, not for a product. */
	uint32_t index = htonl(interface_index);

	return setsockopt(socket, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP, ipv6 ? IPV6_UNICAST_IF : IP_UNICAST_IF,
			  &index, sizeof(index)) == 0;
#else
#error "No way to bind a socket to an interface is known for this system."
#endif
}

const char *platform_authorities(void)
{
#ifdef __APPLE__
	return "/etc/ssl/cert.pem";
#else
	return "/etc/ssl/certs/ca-certificates.crt";
#endif
}

bool platform_trusts(const struct der_certificate *chain, size_t count, const char *host)
{
	(void)chain;
	(void)count;
	(void)host;
	return false;
}

_Noreturn void platform_exit(void)
{
	_exit(0);
}

static bool is_socket(int descriptor, int type)
{
	int actual;
	socklen_t size = sizeof(actual);

	return getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &actual, &size) == 0 && actual == type;
}

int main(void)
{
	const int room = PACKET_BUFFER;
	long descriptors = sysconf(_SC_OPEN_MAX);

	/* Nothing to answer on without a channel. */
	if (!is_socket(CONTROL, SOCK_STREAM) || !is_socket(PACKETS, SOCK_DGRAM))
		return 1;
	if (descriptors < 0 || descriptors > 65536)
		descriptors = 65536;
	for (int descriptor = PACKETS + 1; descriptor < descriptors; descriptor++)
		close(descriptor);
	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR ||
	    setsockopt(PACKETS, SOL_SOCKET, SO_SNDBUF, &room, sizeof(room)) != 0 ||
	    setsockopt(PACKETS, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room)) != 0)
		return 1;
	helper_run();
}
