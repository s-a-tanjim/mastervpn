/* What Windows and Unix do differently. */
#ifndef MASTERVPN_OPENCONNECT_PLATFORM_H
#define MASTERVPN_OPENCONNECT_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The helper itself; it returns only by platform_exit(). platform_*.c has
 * main(), connects the channel and calls this. */
_Noreturn void helper_run(void);

/* The control stream, whole buffers only; false once it has ended. One thread
 * reads and one writes, at the same time. */
bool control_read(void *buffer, size_t size);
bool control_write(const void *buffer, size_t size);

/* The packet connection, as openconnect_setup_tun_fd() takes it. */
#ifdef _WIN32
typedef intptr_t packet_handle;
#else
typedef int packet_handle;
#endif
packet_handle packet_channel(void);

/* Checks that the service confined this process, and gives up what is left:
 * see README.md for each system's list. Called before any server is reached,
 * and after the last thread was started. */
bool platform_confine(void);

/* Runs `watch` in a thread of its own. */
bool platform_start_thread(void (*watch)(void));
void platform_sleep(unsigned seconds);

/* Writes one command byte to the library. */
bool platform_command(intptr_t command_socket, char command);

/* Makes a socket leave through this interface alone, whatever the routes say. */
bool platform_bind(int socket, bool ipv6, uint32_t interface_index);

/* The file with the system's authorities; NULL where they are not in a file and
 * platform_trusts() decides instead. */
const char *platform_authorities(void);

struct der_certificate {
	const unsigned char *bytes;
	size_t length;
};
/* Whether the system trusts this chain, the server's own certificate first, for
 * the host. It fetches nothing from the network. */
bool platform_trusts(const struct der_certificate *chain, size_t count, const char *host);

/* Ends the process at once, without running anything else of it. */
_Noreturn void platform_exit(void);

#endif
