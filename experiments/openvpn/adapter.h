#ifndef PYXIS_OPENVPN_SPIKE_H
#define PYXIS_OPENVPN_SPIKE_H
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
#ifdef PYXIS_OVPN_BUILDING
#define PYXIS_OVPN_API __declspec(dllexport)
#else
#define PYXIS_OVPN_API __declspec(dllimport)
#endif
#else
#define PYXIS_OVPN_API __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* Experimental, process-local C ABI used by the Linux lab and the Windows
 * service. Check ABI version 17 before using the interface. All buffers are borrowed
 * for the call and must be valid for their length.
 * No C++ objects, exceptions, raw logs, or borrowed engine strings cross it.
 * The host serializes create/credentials/transport_pin/transport_pin_resolved/transport_pin_proxy/start/destroy; cancel and snapshot
 * may run concurrently with the worker. Destroy requires all host calls to
 * have finished and joins the worker before releasing the handle.
 * Socket/TUN approval requires a trusted host's verified OS protection.
 * Production integration and live VPN qualification remain pending.
 */
typedef struct pyxis_ovpn pyxis_ovpn;
enum pyxis_result {
    PYXIS_OK = 0, PYXIS_INVALID_ARGUMENT = 1, PYXIS_INVALID_PROFILE = 2,
    PYXIS_UNSUPPORTED = 3, PYXIS_INVALID_STATE = 4, PYXIS_ENGINE_ERROR = 5
};
enum pyxis_phase {
    PYXIS_READY = 0, PYXIS_RUNNING = 1, PYXIS_FINISHED = 2, PYXIS_CANCELLED = 3, PYXIS_FAILED = 4
};
enum pyxis_event {
    PYXIS_EVENT_NONE = 0, PYXIS_EVENT_PROGRESS = 1, PYXIS_EVENT_AUTH_REQUIRED = 2,
    PYXIS_EVENT_AUTH_FAILED = 3, PYXIS_EVENT_ENGINE_ERROR = 4, PYXIS_EVENT_TRANSPORT_DENIED = 5,
    PYXIS_EVENT_TUN_DENIED = 6
};
/* A sticky, sanitized cause for this native handle. Progress cannot clear it;
 * a non-retryable cause can supersede a transient one. Never contains engine text. */
enum pyxis_failure {
    PYXIS_FAILURE_NONE = 0, PYXIS_FAILURE_TRANSPORT = 1,
    PYXIS_FAILURE_AUTHENTICATION = 2, PYXIS_FAILURE_CERTIFICATE = 3,
    PYXIS_FAILURE_UNSUPPORTED = 4, PYXIS_FAILURE_POLICY = 5,
    PYXIS_FAILURE_ENGINE = 6, PYXIS_FAILURE_PEER_UNREACHABLE = 7,
    /* No TCP connection to the pinned HTTP proxy. */
    PYXIS_FAILURE_PROXY_UNREACHABLE = 8,
    /* The proxy refused the sign-in or offers none that sign_in allows. */
    PYXIS_FAILURE_PROXY_AUTHENTICATION = 9,
    /* The proxy refused CONNECT, or its reply is malformed or too large. */
    PYXIS_FAILURE_PROXY_REFUSED = 10,
    /* The server sent PUSH_UPDATE: a new connection gets its new settings. */
    PYXIS_FAILURE_SETTINGS_CHANGED = 11,
    /* The attempt ran out of time while the server waited for a web sign-in. */
    PYXIS_FAILURE_SIGN_IN_TIMEOUT = 12,
    /* The attempt ended for another reason while the server waited for one. */
    PYXIS_FAILURE_SIGN_IN_ENDED = 13
};
typedef struct {
    uint32_t requires_password;
    uint32_t static_challenge;
    uint32_t challenge_echo;
} pyxis_profile_info;
typedef struct {
    uint32_t phase;
    uint32_t event;
    uint64_t event_count;
    uint64_t tun_bytes_in;
    uint64_t tun_bytes_out;
    uint64_t transport_bytes_in;
    uint64_t transport_bytes_out;
    uint32_t stats_available;
    /* Core's CONNECTED event, cleared on interruption/cancel/worker exit.
     * This is not verification of host routing, DNS, or traffic protection. */
    uint32_t connected;
    uint64_t connection_generation;
    uint32_t failure;
    uint32_t reserved;
} pyxis_snapshot;

#define PYXIS_AUTH_MAX_PROMPT 1024
enum pyxis_auth_state {
    PYXIS_AUTH_NONE = 0, PYXIS_AUTH_STATIC = 1, PYXIS_AUTH_DYNAMIC = 2,
    PYXIS_AUTH_WAITING = 3, PYXIS_AUTH_INVALID = 4, PYXIS_AUTH_CANCELLED = 5,
    PYXIS_AUTH_CONSUMED = 6
};
/* Only STATIC/DYNAMIC expose a prompt. UTF-8 bytes are length-delimited and
 * untrusted display text, never HTML, a URL to open, or diagnostics. Cookies,
 * state IDs, and usernames stay inside the native handle. */
typedef struct {
    uint64_t generation;
    uint32_t state;
    uint32_t echo;
    uint32_t response_required;
    uint32_t prompt_length;
    uint8_t prompt[PYXIS_AUTH_MAX_PROMPT];
} pyxis_auth_offer;

#define PYXIS_SIGN_IN_MAX_TEXT 2112
enum pyxis_sign_in_state {
    PYXIS_SIGN_IN_NONE = 0,
    /* The server holds the attempt (PYXIS_AUTH_WAITING) and named no page yet. */
    PYXIS_SIGN_IN_PENDING = 1,
    /* text is the server's whole request, such as "WEB_AUTH::https://...". */
    PYXIS_SIGN_IN_REQUESTED = 2,
    /* Too long, or with characters no request holds; the text is dropped. */
    PYXIS_SIGN_IN_REFUSED = 3
};
/* text is untrusted, length-delimited UTF-8 and can carry a one-time code. The
 * host checks it before showing, opening or logging any of it. timeout_seconds
 * is how long the server holds the attempt, 0 when it did not say; Core ends
 * the attempt after half the renegotiation interval at the latest. */
typedef struct {
    uint32_t state;
    uint32_t timeout_seconds;
    uint32_t length;
    uint8_t text[PYXIS_SIGN_IN_MAX_TEXT];
} pyxis_sign_in;

#define PYXIS_TUN_MAX_ADDRESSES 2
#define PYXIS_TUN_MAX_ROUTES 256
#define PYXIS_TUN_MAX_DNS 16
/* Search domains the server pushes; more are ignored. Each is NUL-terminated. */
#define PYXIS_TUN_MAX_DOMAINS 64
#define PYXIS_TUN_DOMAIN_SIZE 256
enum pyxis_tun_state {
    PYXIS_TUN_EMPTY = 0, PYXIS_TUN_BUILDING = 1, PYXIS_TUN_REVIEW = 2,
    PYXIS_TUN_REJECTED = 3, PYXIS_TUN_CANCELLED = 4, PYXIS_TUN_TIMED_OUT = 5,
    PYXIS_TUN_INVALID = 6, PYXIS_TUN_CLOSED = 7,
    PYXIS_TUN_APPROVED = 8, PYXIS_TUN_HANDED_OFF = 9
};
enum pyxis_tun_error {
    PYXIS_TUN_NO_ERROR = 0, PYXIS_TUN_BAD_VALUE = 1, PYXIS_TUN_LIMIT = 2,
    PYXIS_TUN_UNSUPPORTED = 3, PYXIS_TUN_BAD_ORDER = 4
};
/* Network-order bytes; IPv4 uses the first four bytes and twelve zero bytes.
 * family is 4 or 6; zero denotes an absent optional address. */
typedef struct { uint32_t family; uint8_t bytes[16]; } pyxis_ip;
enum pyxis_transport_protocol { PYXIS_TRANSPORT_TCP = 6, PYXIS_TRANSPORT_UDP = 17 };
typedef struct {
    pyxis_ip remote;
    uint32_t port;
    uint32_t protocol;
} pyxis_transport_target;
enum pyxis_proxy_sign_in {
    PYXIS_PROXY_NONE = 0, PYXIS_PROXY_DIGEST = 1,
    /* Digest when offered, otherwise Basic: the password is readable on the way. */
    PYXIS_PROXY_BASIC = 2
};
/* The credentials are UTF-8 of 1 to 255 bytes without control characters, the
 * username also without ':', '"' and '\\'; both empty for PYXIS_PROXY_NONE. */
typedef struct {
    pyxis_transport_target target;
    uint32_t remote_index;
    uint32_t sign_in;
    const uint8_t *username;
    size_t username_length;
    const uint8_t *password;
    size_t password_length;
} pyxis_proxy;
enum pyxis_transport_state {
    PYXIS_TRANSPORT_EMPTY = 0, PYXIS_TRANSPORT_REVIEW = 1, PYXIS_TRANSPORT_APPROVED = 2,
    PYXIS_TRANSPORT_RELEASED = 3, PYXIS_TRANSPORT_REJECTED = 4, PYXIS_TRANSPORT_CANCELLED = 5,
    PYXIS_TRANSPORT_TIMED_OUT = 6, PYXIS_TRANSPORT_INVALID = 7, PYXIS_TRANSPORT_CLOSED = 8
};
enum pyxis_transport_error {
    PYXIS_TRANSPORT_NO_ERROR = 0, PYXIS_TRANSPORT_MISMATCH = 1,
    PYXIS_TRANSPORT_BAD_SOCKET = 2, PYXIS_TRANSPORT_LIMIT = 3, PYXIS_TRANSPORT_BAD_ORDER = 4
};
/* Only REVIEW exposes metadata. A socket descriptor crosses the ABI only
 * through pyxis_ovpn_transport_lend, on phones. A socket
 * cookie identifies a socket during its lifetime, never authorization by itself.
 * On Windows, macOS and phones mark, socket_cookie and namespace_* are always zero (absent). */
typedef struct {
    uint64_t generation;
    uint32_t state;
    uint32_t error;
    pyxis_transport_target target;
    uint32_t mark;
    uint64_t socket_cookie;
    uint64_t namespace_device;
    uint64_t namespace_inode;
} pyxis_transport_offer;
typedef struct {
    pyxis_ip local;
    uint32_t prefix;
    pyxis_ip gateway;
    uint32_t net30;
} pyxis_tun_address;
typedef struct {
    pyxis_ip network;
    uint32_t prefix;
    int32_t metric;
    uint32_t exclude;
} pyxis_tun_route;
typedef struct { pyxis_ip address; int32_t priority; } pyxis_tun_dns;
typedef struct {
    uint64_t generation;
    uint32_t state;
    uint32_t error;
    uint32_t mtu;
    int32_t route_metric;
    uint32_t redirect_ipv4;
    uint32_t redirect_ipv6;
    uint32_t redirect_flags;
    uint32_t allow_ipv4;
    uint32_t allow_ipv6;
    uint32_t allow_local_dns;
    pyxis_ip remote;
    uint32_t address_count;
    uint32_t route_count;
    uint32_t dns_count;
    pyxis_tun_address addresses[PYXIS_TUN_MAX_ADDRESSES];
    pyxis_tun_route routes[PYXIS_TUN_MAX_ROUTES];
    pyxis_tun_dns dns[PYXIS_TUN_MAX_DNS];
    uint32_t domain_count;
    char domains[PYXIS_TUN_MAX_DOMAINS][PYXIS_TUN_DOMAIN_SIZE];
} pyxis_tun_offer;

PYXIS_OVPN_API uint32_t pyxis_ovpn_abi_version(void);
/* Announce to the server that this client can sign in at a web page (IV_SSO).
 * Only for a profile whose user allowed it. */
#define PYXIS_CREATE_WEB_SIGN_IN 1u
PYXIS_OVPN_API int pyxis_ovpn_create(const uint8_t *profile, size_t length, uint32_t flags, pyxis_profile_info *info, pyxis_ovpn **out);
PYXIS_OVPN_API int pyxis_ovpn_credentials(pyxis_ovpn *, const uint8_t *username, size_t username_length,
                         const uint8_t *password, size_t password_length,
                         const uint8_t *response, size_t response_length);
/* Pin one exact numeric remote from this handle's profile before start. READY,
 * uncancelled handles accept one successful selection; failure leaves it unset.
 * Copies the target. Core's remote override uses a cached numeric IP and explicit
 * family/port/protocol on every attempt; changing targets requires a new handle.
 * This is selection only, never socket/route/firewall authorization. Unpinned
 * numeric-only handles remain usable for failure probes; their sockets are denied. */
PYXIS_OVPN_API int pyxis_ovpn_transport_pin(pyxis_ovpn *, const pyxis_transport_target *);
/* Pin a trusted host's validated DNS result to one zero-based profile remote.
 * Only hostname remotes accept this path; port, transport and explicit IP family
 * must match Core's parsing of that remote. No DNS lookup occurs here. The host
 * must authorize and resolve the selected name before protection or through its
 * own qualified protected resolver. The copied address stays fixed on this
 * handle; Core receives it as a cached override and performs no name lookup.
 * Any profile containing hostnames must be pinned before start, including when
 * selecting a numeric alternative. This does not authorize sockets or TUN. */
PYXIS_OVPN_API int pyxis_ovpn_transport_pin_resolved(pyxis_ovpn *, uint32_t remote_index, const pyxis_transport_target *);
/* Reach one zero-based TCP profile remote through an HTTP proxy at a numeric
 * address, instead of transport_pin or transport_pin_resolved. The proxy is then
 * the only endpoint in transport and TUN offers; it gets the remote's name and
 * port in CONNECT and looks the name up, so this library never does. A proxy
 * that asks for a sign-in closes the first connection: expect a second
 * transport offer. At most two requests are made, no redirect is followed, and
 * the proxy's credentials are never sent to the VPN server or the reverse. */
PYXIS_OVPN_API int pyxis_ovpn_transport_pin_proxy(pyxis_ovpn *, const pyxis_proxy *);
PYXIS_OVPN_API int pyxis_ovpn_transport_read(pyxis_ovpn *, pyxis_transport_offer *out);
PYXIS_OVPN_API int pyxis_ovpn_transport_reject(pyxis_ovpn *, uint64_t generation);
/* Linux only, concurrently callable with the worker. Approve the exact pending
 * socket within its 10-second deadline, using a nonzero controller-owned mark.
 * Before calling, the trusted host must bind the offer to this handle/session,
 * independently match the selected endpoint and namespace, and verify owned
 * routes/firewall protection for that endpoint/mark. This library does not apply
 * or verify firewall/routes. SIOCGSKNS requires CAP_NET_ADMIN in the socket's
 * namespace; approval requires that namespace on the calling thread as well.
 * Rechecks socket identity, family/type/protocol, unconnected/unbound state, and
 * zero mark; sets SO_MARK and reads it back before waking Core. OK is queued
 * permission, not a handshake or Connected state. Failure may have set the mark
 * but never releases transport. Core always owns its original socket; the gate
 * closes only its own CLOEXEC duplicate. After RELEASED, cancellation can race
 * Core's connect/send: retain the guard until stop/join and verified cleanup. */
PYXIS_OVPN_API int pyxis_ovpn_transport_approve(pyxis_ovpn *, uint64_t generation, uint32_t mark);
/* Windows and macOS (UNSUPPORTED on Linux), concurrently callable with the worker.
 * Approve the exact pending socket within its 10-second deadline by binding its
 * sends to one nonzero interface index (Windows IP_UNICAST_IF / IPV6_UNICAST_IF,
 * macOS IP_BOUND_IF / IPV6_BOUND_IF), the counterpart of the Linux mark. Before
 * calling, the trusted host must have armed a permit for this endpoint (WFP or
 * the pf anchor) and chosen a physical interface.
 * Rechecks family/type/protocol and that the socket is unconnected, unbound
 * and not yet bound to an interface, then sets the option and reads it back.
 * On Windows the adapter never duplicates or closes Core's socket; on macOS
 * it holds a CLOEXEC duplicate while Core waits. OK is queued permission,
 * not a handshake. Linux returns UNSUPPORTED. */
PYXIS_OVPN_API int pyxis_ovpn_transport_approve_interface(pyxis_ovpn *, uint64_t generation, uint32_t interface_index);
PYXIS_OVPN_API int pyxis_ovpn_start(pyxis_ovpn *);
PYXIS_OVPN_API int pyxis_ovpn_cancel(pyxis_ovpn *);
PYXIS_OVPN_API int pyxis_ovpn_snapshot(pyxis_ovpn *, pyxis_snapshot *out);
#define PYXIS_FAILURE_REASON_SIZE 128
/* Why the sticky failure was set, for diagnostics: NUL-terminated printable
 * ASCII, a Core error label such as AUTH_FAILED or CLIENT_HALT, optionally
 * followed by a Pyxis refusal naming options (never their values). Never
 * server or engine text. Empty while there is no failure. */
PYXIS_OVPN_API int pyxis_ovpn_failure_reason(pyxis_ovpn *, char *out, size_t size);
PYXIS_OVPN_API int pyxis_ovpn_auth_read(pyxis_ovpn *, pyxis_auth_offer *out);
/* The server's request for a web sign-in, only while auth_read says WAITING and
 * the handle was created with PYXIS_CREATE_WEB_SIGN_IN. The tunnel offer follows
 * once the server has seen the user sign in; nothing is answered here. */
PYXIS_OVPN_API int pyxis_ovpn_sign_in_read(pyxis_ovpn *, pyxis_sign_in *out);
/* Join a terminal FINISHED/FAILED attempt without a classified failure, preserving its
 * pending dynamic challenge. Rejects running/ready/cancelled attempts, missing
 * or stale generations, and classified failures. Successful repeated calls for
 * the same pending generation are idempotent. Serialize with start, reply,
 * another join and destroy; cancellation/snapshot may run concurrently.
 * Success proves the old worker has joined, not host-policy cleanup. The host
 * may now reconcile the old tunnel under a retained guard before showing a
 * prompt. No cookie leaves this owner. Cancellation still erases the offer. */
PYXIS_OVPN_API int pyxis_ovpn_auth_join(pyxis_ovpn *source, uint64_t generation);
/* Answer a pending dynamic challenge from a FINISHED/FAILED source handle into
 * a different READY handle created from byte-identical profile input with the
 * same selected remote index, proxy and numeric target (or both numeric-only, unpinned
 * failure probes). The target
 * must have no submitted credentials. The source generation must have passed
 * auth_join and have no classified failure. A matching generation is consumed once,
 * only after Core accepts credentials; errors preserve it for correction.
 * response is borrowed/copied. No cookie crosses this boundary. The host must
 * bind both handles to its authorized session and endpoint, independently of
 * profile identity. It must
 * serialize this with other lifecycle commands, destroy the joined source, then
 * start the target. This does not start a connection or approve networking. */
PYXIS_OVPN_API int pyxis_ovpn_auth_reply(pyxis_ovpn *source, uint64_t generation, pyxis_ovpn *target,
                                    const uint8_t *response, size_t response_length);
/* Only REVIEW contains settings. Copy before returning; no borrowed pointers.
 * This is a proposal, not permission to apply routes/DNS or proof of a tunnel.
 * Reads, rejection, and approval may run concurrently with the worker. */
PYXIS_OVPN_API int pyxis_ovpn_tun_read(pyxis_ovpn *, pyxis_tun_offer *out);
PYXIS_OVPN_API int pyxis_ovpn_tun_reject(pyxis_ovpn *, uint64_t generation);
/* Linux and macOS: supply an independently configured, protected TUN. On Linux
 * an IFF_TUN|IFF_NO_PI device; requires CAP_NET_ADMIN and the descriptor's
 * network namespace on the calling thread, and explicit rtnetlink TUN attributes
 * disambiguate the ioctl's PI/filter bit. On macOS a read-write utun control
 * socket (UNVERIFIED on a real Mac); Core adds and strips its 4-byte header.
 * The host must validate this handle's proposal and verify its OS policy first.
 * fd is borrowed for the call. On OK the adapter owns a CLOEXEC duplicate; the
 * host still owns the original and should close it when no longer needed.
 * All errors leave the original owned by the host. The host must not reconfigure
 * or use it for packet I/O while Core owns the duplicate. File status flags are
 * shared; Core may enable nonblocking I/O on the shared open-file description.
 * OK means queued, not established or protected. Cancellation/teardown closes a
 * queued duplicate; after HANDED_OFF Core owns and closes it. Never close a raw
 * descriptor reported/remembered by another owner. Windows returns UNSUPPORTED.
 * The controller remains responsible for routes/DNS/guard cleanup after join. */
PYXIS_OVPN_API int pyxis_ovpn_tun_approve(pyxis_ovpn *, uint64_t generation, int32_t fd);
/* Android and iOS, in a library built with PYXIS_OVPN_PHONE: the only approvals
 * there, and UNSUPPORTED elsewhere. A review on phones lasts 25 seconds, not 10.
 *
 * For each transport offer: check it, lend the socket, have the system keep it
 * out of the VPN, close the duplicate, then approve.
 *
 * transport_lend gives a CLOEXEC duplicate of the socket under review, or -1 on
 * any error. The caller closes it and sets nothing else on it: it shares the
 * socket with Core. Callable again within the same review. */
PYXIS_OVPN_API int pyxis_ovpn_transport_lend(pyxis_ovpn *, uint64_t generation, int32_t *fd);
/* The host kept the lent socket out of the VPN. Rechecks family, type, and that
 * the socket is unconnected and unbound, then releases Core. A socket that was
 * never lent, or changed, ends the review (UNSUPPORTED) and nothing is sent. */
PYXIS_OVPN_API int pyxis_ovpn_transport_approve_protected(pyxis_ovpn *, uint64_t generation);
/* Supply one end of an AF_UNIX SOCK_DGRAM socket pair in place of a TUN: one IP
 * packet per datagram, on iOS behind the 4-byte address family that a utun has.
 * The host moves the packets between the other end and the system's VPN, whose
 * settings from this proposal it has verified. fd is borrowed as in tun_approve;
 * the host closes its copy of this end. Core writes on its worker and waits
 * while the socket is full: read the other end until destroy has returned. */
PYXIS_OVPN_API int pyxis_ovpn_tun_approve_packets(pyxis_ovpn *, uint64_t generation, int32_t fd);
#if defined(_WIN32)
#define PYXIS_WINAPI __stdcall
#else
#define PYXIS_WINAPI
#endif
/* The host's Wintun session (wintun.h 0.14), borrowed. The function pointers
 * are wintun.dll's own exports; session is a WINTUN_SESSION_HANDLE and the
 * read-wait event is owned by the session (the adapter duplicates it and never
 * closes the original). size must be sizeof(pyxis_wintun_io). */
typedef struct {
    uint32_t size;
    uint32_t reserved;
    void *session;
    uint8_t *(PYXIS_WINAPI *receive)(void *session, uint32_t *packet_size);
    void (PYXIS_WINAPI *release)(void *session, const uint8_t *packet);
    uint8_t *(PYXIS_WINAPI *allocate)(void *session, uint32_t packet_size);
    void (PYXIS_WINAPI *send)(void *session, const uint8_t *packet);
    void *(PYXIS_WINAPI *read_wait_event)(void *session);
} pyxis_wintun_io;
/* Windows only (UNSUPPORTED elsewhere): supply an adapter the host created and
 * configured from this handle's proposal (addresses, MTU, routes, DNS, WFP
 * permit), as a started Wintun session. Same review rules and deadline as
 * pyxis_ovpn_tun_approve. The session and every pointer must stay valid until
 * pyxis_ovpn_destroy returns: join the engine first, then end the session, then
 * close the adapter. Core only moves packets; it never configures the OS. */
PYXIS_OVPN_API int pyxis_ovpn_tun_approve_wintun(pyxis_ovpn *, uint64_t generation, const pyxis_wintun_io *io);
PYXIS_OVPN_API int pyxis_ovpn_destroy(pyxis_ovpn *);
#ifdef __cplusplus
}
#endif
#endif
