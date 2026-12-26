/* The channel between the controller ("service") and the OpenConnect helper.
 *
 * THIS FILE IS THE SPECIFICATION. The service's side is written from it.
 *
 * What the service must hold to, first of all:
 *   - The helper's end of the control stream must be in BLOCKING mode on Unix.
 *     Otherwise the helper takes the first empty read for the stream's end and
 *     exits without a status.
 *   - Send no packets before the tunnel's REPORT, and none longer than the
 *     INTERNAL_IP4_MTU in it.
 *   - On macOS every packet, both ways, carries a 4-byte big-endian address
 *     family before it, 2 or 30, as on a utun device.
 *   - The server may assign an MTU above the one asked for. The service decides
 *     whether to accept it; packets follow the REPORT, not the START.
 *   - On Windows, make both pipes with their DACL, start the helper, and put it
 *     in its job BEFORE sending START. Without the job it answers
 *     STATUS_NOT_CONFINED.
 *
 * 1. Two connections
 * ------------------
 *   control   a byte stream both ways, with the messages of section 2.
 *             Its end ends the helper at once, whatever it is doing.
 *   packets   message boundaries are kept: one message is one IP packet.
 *
 *             Unix                                 Windows
 *   control   descriptor 3, socketpair SOCK_STREAM  pipe  <base>-control  (byte mode)
 *   packets   descriptor 4, socketpair SOCK_DGRAM   pipe  <base>-packets  (message mode)
 *
 *   <base> is \\.\pipe\MasterVPN-openconnect-<id>, <id> being 32 lower-case
 *   hexadecimal digits the service draws for each attempt and passes as the one
 *   start argument of the helper's Windows service. The service makes both
 *   pipes before it starts the helper: duplex, overlapped, one instance, first
 *   instance only, no remote clients, a DACL for SYSTEM and the helper's account.
 *   The packet pipe's DACL must grant FILE_WRITE_ATTRIBUTES, which setting the
 *   read mode takes. The service puts the helper in its job (one process, killed
 *   on close) before it sends START: the helper refuses to go on without it.
 *
 *   On Unix the service starts the helper as its own user, never root, which
 *   the helper refuses. Descriptors 0 to 2 are /dev/null; every descriptor above
 *   4 is closed.
 *
 * 2. Control messages
 * -------------------
 *   Every integer is unsigned and big-endian.
 *
 *     offset 0  u16  type
 *            2  u16  zero
 *            4  u32  length of the body
 *            8       body
 *
 *   From the service:
 *     START  (1)  body of section 3, at most START_MAX bytes. The first message,
 *                 sent once.
 *     STOP   (2)  empty body. Log out and end: the helper answers with ENDED and
 *                 is gone within STOP_SECONDS. May be sent any time after START.
 *   From the helper:
 *     REACHED (16)  empty body. A server proved itself over TLS for the first
 *                   time. From now on credentials may have been sent, so an
 *                   attempt that brings no tunnel up is not repeated.
 *     REPORT  (17)  text of section 4, 1 to REPORT_MAX bytes.
 *     RECONNECTING (19)  empty body, only after the tunnel's REPORT. The server
 *                   is lost: dead peer detection found it silent, or a new
 *                   connection to it failed. The helper goes on trying.
 *     RECONNECTED (20)  empty body, after RECONNECTING: the server took the
 *                   session's cookie again.
 *     ENDED   (18)  u16 status of section 5. The last message; the helper then
 *                   exits and closes both connections.
 *
 *   A message of another type, with a non-zero second field, too long, out of
 *   its turn or cut short is an error on either side. The helper answers a bad
 *   START with ENDED and exits; after START, anything but STOP makes it exit at
 *   once. The service must end the helper on any error.
 *
 * 3. START
 * --------
 *     u32  START_MAGIC
 *     u16  CHANNEL_VERSION
 *     u16  number of fields
 *     fields: u16 id, u16 zero, u32 length, value
 *
 *   Fields come in ascending order of id, each at most once, with nothing after
 *   the last. An unknown id is an error. "Text" is UTF-8 without a terminating
 *   NUL and without any control character (C0, DEL, C1). "PEM" is ASCII text of
 *   PEM blocks: printable characters, tab, CR and LF.
 *
 *     id  name              value                          length
 *      1  PROTOCOL          u8: 1 AnyConnect,              1
 *                           2 GlobalProtect, 3 Fortinet
 *      2  HOST              A-Z a-z 0-9 - . _, or an     1..253
 *                           IPv6 address without
 *                           brackets or zone; proven by the
 *                           certificate and sent as SNI
 *      3  PORT              u16, not 0                     2
 *      4  PATH              A-Z a-z 0-9 - . _ ~ /          1..255
 *      5  ADDRESS           the pinned address             4 (IPv4), 16 (IPv6)
 *      6  INTERFACE         u32, not 0: the index of the   4
 *                           interface every socket is
 *                           bound to
 *      7  MTU               u16, 576..1500: asked of the   2
 *                           server, which may exceed it
 *      8  SIGN_IN           u8: 1 password, 2 password     1
 *                           and code, 3 certificate,
 *                           4 browser
 *      9  GROUP             text                           1..255
 *     10  USERNAME          text                           1..255
 *     11  PASSWORD          text                           1..255
 *     12  CODE              text                           1..255
 *     13  TRUST             u8: 1 the system's             1
 *                           authorities, 2 CA, 3 PIN
 *     14  CA                PEM certificates               1..CA_MAX
 *     15  PIN               SHA-256 of the server's        32
 *                           public key (SPKI)
 *     16  CERTIFICATE       PEM, the client's first        1..CERTIFICATE_MAX
 *     17  KEY               PEM, not encrypted             1..KEY_MAX
 *
 *   Always there: PROTOCOL, HOST, PORT, ADDRESS, INTERFACE, MTU, SIGN_IN, TRUST.
 *   Exactly as SIGN_IN needs: USERNAME and PASSWORD for password; these and CODE
 *   for password and code; neither for certificate and browser.
 *   CERTIFICATE and KEY come together: needed for certificate, allowed with
 *   password and password and code, refused with browser.
 *   CA is there if and only if TRUST is 2, PIN if and only if TRUST is 3.
 *   PATH, GROUP, CERTIFICATE, KEY and sign-in 3 and 4 are AnyConnect's alone.
 *
 * 4. REPORT
 * ---------
 *   Exactly the text that mastervpn_core::remote_access::openconnect
 *   Report::parse reads, every line ended by LF:
 *     "sign-in\n<url>\n"            the page to open; at most one, and only
 *                                   with sign-in 4. The helper then waits for
 *                                   the browser on [::1]:29786.
 *     "tunnel\n<NAME>=<value>\n..." what the server assigned; exactly one.
 *   The server chose every value. The helper checks only that each is one line
 *   of UTF-8; whether it is acceptable is the service's decision.
 *
 *   After the tunnel's report, and not before, both sides may send packets.
 *   A packet is 1 to INTERNAL_IP4_MTU bytes. A longer one ends the helper on
 *   Windows and is cut on Unix, so the service must not send any.
 *   On macOS, each packet has the 4 bytes a utun device puts before it: the
 *   address family, AF_INET (2) or AF_INET6 (30), as a big-endian u32. They are
 *   not counted in the MTU. On Windows and Linux a packet has nothing before it.
 *   The helper does not check source addresses; the service does.
 *
 * 5. ENDED
 * --------
 *   The statuses below. "retry" marks those after which another attempt sends
 *   nothing twice. After a tunnel report every end is a lost connection,
 *   whatever its status, but for STATUS_COMPRESSION_FORCED: that one is final
 *   then too. A new attempt would sign in again, and be refused only after the
 *   password was sent.
 *
 * 6. States of the helper
 * -----------------------
 *   WAITING    reads START             -> CONNECTING, or ENDED
 *   CONNECTING                         -> SIGNING_IN after REACHED, or ENDED
 *   SIGNING_IN may send one sign-in    -> CARRYING after the tunnel's REPORT,
 *              REPORT                     or ENDED
 *   CARRYING   packets; reconnects by  -> ENDED
 *              itself for 30 s and the
 *              time its attempts take,
 *              and may say so each time
 *   ENDED      sent, then the process exits. An exit without it is a crash, or
 *              the end of the control stream.
 *   The helper has no deadline of its own but the reconnect's: the service sets
 *   the time a sign-in may take.
 */
#ifndef MASTERVPN_OPENCONNECT_CHANNEL_H
#define MASTERVPN_OPENCONNECT_CHANNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CHANNEL_VERSION 1u
#define START_MAGIC 0x4D564F43u /* "MVOC" */

#define HEADER_SIZE 8u
#define START_MAX (256u * 1024u)
#define REPORT_MAX (16u * 1024u)
#define URL_MAX_BYTES 2048u

#define HOST_MAX 253u
#define TEXT_MAX 255u
#define CA_MAX (128u * 1024u)
#define CERTIFICATE_MAX (64u * 1024u)
#define KEY_MAX (32u * 1024u)
#define PIN_SIZE 32u
#define MTU_MIN 576u
#define MTU_MAX 1500u

#define STOP_SECONDS 3u

enum message_type {
	MESSAGE_START = 1,
	MESSAGE_STOP = 2,
	MESSAGE_REACHED = 16,
	MESSAGE_REPORT = 17,
	MESSAGE_ENDED = 18,
	MESSAGE_RECONNECTING = 19,
	MESSAGE_RECONNECTED = 20,
};

/* In brackets, the failure the service reports for it. */
enum status {
	/* The service asked for it. */
	STATUS_STOPPED = 0,
	/* START is not what section 3 describes. [engineFailed] */
	STATUS_BAD_MESSAGE = 1,
	/* START has another CHANNEL_VERSION. [engineFailed] */
	STATUS_BAD_VERSION = 2,
	/* The helper was started as root, or outside its job. [engineFailed] */
	STATUS_NOT_CONFINED = 3,
	/* Memory, a system call or the library failed. [engineFailed] */
	STATUS_INTERNAL = 4,
	/* No TCP connection. [peerUnreachable, retry] */
	STATUS_UNREACHABLE = 5,
	/* The TLS handshake failed for another reason than the certificate.
	 * [transport, retry] */
	STATUS_TLS_FAILED = 6,
	/* Chain, name or pin. [certificateRejected] */
	STATUS_CERTIFICATE_REJECTED = 7,
	/* The server refused a credential or asked for one more.
	 * [authenticationRejected] */
	STATUS_SIGN_IN_REFUSED = 8,
	/* A form has a field with no known meaning; nothing was sent for that
	 * form. [authenticationRejected] */
	STATUS_FIELD_REFUSED = 9,
	/* The server's list lacks GROUP, or there are several groups and no
	 * GROUP. [authenticationRejected] */
	STATUS_GROUP_REFUSED = 10,
	/* The server was reached and brought no tunnel up.
	 * [authenticationRejected] */
	STATUS_SIGN_IN_ENDED = 11,
	/* It wants a web sign-in that was not chosen or that only an embedded
	 * browser can do. [signInUnsupported] */
	STATUS_WEB_SIGN_IN_UNSUPPORTED = 12,
	/* The helper could not listen on [::1]:29786, as when another program
	 * does. It never tries another port. [signInUnsupported] */
	STATUS_SIGN_IN_PORT_BUSY = 13,
	/* It wants to run a program that inspects this computer.
	 * [unsupportedConfiguration] */
	STATUS_HOST_SCAN = 14,
	/* It sends its users to another host or port.
	 * [unsupportedConfiguration] */
	STATUS_REDIRECTED = 15,
	/* What it assigned does not fit a report. [engineFailed] */
	STATUS_SETTINGS_REFUSED = 16,
	/* OpenSSL cannot use CA, CERTIFICATE or KEY.
	 * [unsupportedConfiguration] */
	STATUS_CREDENTIALS_UNUSABLE = 17,
	/* The tunnel was up and is over. [transport, retry as the sign-in
	 * allows] */
	STATUS_SESSION_ENDED = 18,
	/* It switched on compression, which the helper never offers. Final, also
	 * after a tunnel report. [unsupportedConfiguration] */
	STATUS_COMPRESSION_FORCED = 19,
};

enum protocol {
	PROTOCOL_ANYCONNECT = 1,
	PROTOCOL_GLOBALPROTECT = 2,
	PROTOCOL_FORTINET = 3,
};

enum sign_in {
	SIGN_IN_PASSWORD = 1,
	SIGN_IN_PASSWORD_AND_CODE = 2,
	SIGN_IN_CERTIFICATE = 3,
	SIGN_IN_BROWSER = 4,
};

enum trust {
	TRUST_SYSTEM = 1,
	TRUST_CA = 2,
	TRUST_PIN = 3,
};

/* A START that was checked. Text is NUL-terminated and empty when absent. */
struct start {
	uint32_t protocol;
	uint32_t port;
	uint32_t interface_index;
	uint32_t mtu;
	uint32_t sign_in;
	uint32_t trust;
	uint32_t address_size; /* 4 or 16 */
	unsigned char address[16];
	unsigned char pin[PIN_SIZE];
	char host[HOST_MAX + 1];
	char path[TEXT_MAX + 1];
	char group[TEXT_MAX + 1];
	char username[TEXT_MAX + 1];
	char password[TEXT_MAX + 1];
	char code[TEXT_MAX + 1];
	char ca[CA_MAX + 1];
	char certificate[CERTIFICATE_MAX + 1];
	char key[KEY_MAX + 1];
};

struct header {
	uint16_t type;
	uint32_t length;
};

/* False when the second field is not zero. */
bool header_read(const unsigned char bytes[HEADER_SIZE], struct header *header);
void header_write(unsigned char bytes[HEADER_SIZE], enum message_type type, uint32_t length);

/* Reads the body of a START. On false, `start` is wiped and `refusal` says
 * what to answer. */
bool start_read(const unsigned char *body, size_t length, struct start *start, enum status *refusal);

#endif
