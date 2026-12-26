/* The OpenConnect helper: libopenconnect without privileges and without a
 * tunnel device, driven over the channel of channel.h. Nothing a server or the
 * library says is ever printed; only statuses and reports leave the process. */
#include "channel.h"
#include "forms.h"
#include "platform.h"
#include "report.h"
#include "text.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#endif

#include <openconnect.h>

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

/* As the openconnect program calls itself: Cisco's servers want the word. */
#define USER_AGENT "Open AnyConnect VPN Agent"
/* What servers are told for this computer's name. */
#define LOCAL_NAME "localhost"
#define DEAD_PEER_SECONDS 30
#define RECONNECT_SECONDS 30
#define CHAIN_MAX 16

/* One process serves one attempt. */
static struct start start;
static struct report report;
static struct sign_in_state sign_in_state;
static struct openconnect_info *vpn;
static intptr_t command_socket;
static atomic_bool stop_requested;
/* A TLS server proved itself at least once. */
static bool reached;
/* The current connection was looked at once its handshake was done. */
static bool connection_checked;
/* certificate_callback() accepted the current connection's certificate. */
static bool certificate_accepted;
static bool page_reported;
static bool tunnel_reported;
/* The service was told that the server is lost, and not yet that it is back. */
static bool reconnecting;

/* Sends one message. A service that is gone ends the helper. */
static void send_message(enum message_type type, const void *body, size_t length)
{
	unsigned char header[HEADER_SIZE];

	header_write(header, type, (uint32_t)length);
	if (!control_write(header, sizeof(header)) || (length && !control_write(body, length)))
		platform_exit();
}

/* Says why and ends the process. Called from the library's callbacks too: it
 * would go on after some of their refusals. */
static _Noreturn void finish(enum status status)
{
	const unsigned char body[2] = { (unsigned char)((unsigned)status >> 8), (unsigned char)status };

	wipe(&start, sizeof(start));
	send_message(MESSAGE_ENDED, body, sizeof(body));
	platform_exit();
}

/* The thread that reads the control stream after START. */
static void watch_service(void)
{
	unsigned char bytes[HEADER_SIZE];
	struct header header;

	if (control_read(bytes, sizeof(bytes)) && header_read(bytes, &header) &&
	    header.type == MESSAGE_STOP && header.length == 0) {
		atomic_store(&stop_requested, true);
		if (platform_command(command_socket, OC_CMD_CANCEL))
			platform_sleep(STOP_SECONDS);
	}
	platform_exit();
}

static void read_start(void)
{
	static unsigned char body[START_MAX];
	unsigned char bytes[HEADER_SIZE];
	struct header header;
	enum status refusal;
	bool valid;

	if (!control_read(bytes, sizeof(bytes)))
		platform_exit();
	if (!header_read(bytes, &header) || header.type != MESSAGE_START || header.length > sizeof(body))
		finish(STATUS_BAD_MESSAGE);
	if (!control_read(body, header.length))
		platform_exit();
	valid = start_read(body, header.length, &start, &refusal);
	wipe(body, sizeof(body));
	if (!valid)
		finish(refusal);
}

/* On Windows OpenSSL knows no authorities, and with a pin it is given none, so
 * its own check always fails and certificate_callback() decides. */
static bool callback_decides(void)
{
	return start.trust == TRUST_PIN || (start.trust == TRUST_SYSTEM && !platform_authorities());
}

/* Failures that the library tells only by a message. `format` is a constant of
 * its own, never text of the server's, and this release's is pinned. */
static void refuse_known_failure(const char *format)
{
	static const struct {
		const char *start;
		enum status status;
	} FAILURES[] = {
		{ "Error: Server asked us to ", STATUS_HOST_SCAN },
		{ "Error: Running the 'Cisco Secure Desktop' trojan", STATUS_HOST_SCAN },
		{ "No SSO handler", STATUS_WEB_SIGN_IN_UNSUPPORTED },
		{ "When SAML authentication is complete", STATUS_WEB_SIGN_IN_UNSUPPORTED },
		{ "Unknown SAML method", STATUS_WEB_SIGN_IN_UNSUPPORTED },
		{ "Failed to listen on local port 29786", STATUS_SIGN_IN_PORT_BUSY },
		{ "Loading certificate failed. Aborting.", STATUS_CREDENTIALS_UNUSABLE },
		{ "Failed to read the CA certificates", STATUS_CREDENTIALS_UNUSABLE },
		{ "Server switched on compression that was not offered", STATUS_COMPRESSION_FORCED },
		{ "Failed to set the TLS version and ciphers", STATUS_INTERNAL },
	};

	for (size_t at = 0; at < sizeof(FAILURES) / sizeof(FAILURES[0]); at++) {
		if (strncmp(format, FAILURES[at].start, strlen(FAILURES[at].start)) == 0)
			finish(FAILURES[at].status);
	}
}

/* Tells the service that the server is lost, which the library also says only by
 * a message; it reconnects by itself then. */
static void report_loss(const char *format)
{
	static const char *const LOSSES[] = {
		/* AnyConnect, GlobalProtect, Fortinet. */
		"CSTP Dead Peer Detection detected dead peer!",
		"GPST Dead Peer Detection detected dead peer!",
		"Detected dead peer!",
		"Failed to reconnect to host ",
	};

	if (!tunnel_reported || reconnecting)
		return;
	for (size_t at = 0; at < sizeof(LOSSES) / sizeof(LOSSES[0]); at++) {
		if (strncmp(format, LOSSES[at], strlen(LOSSES[at])) == 0) {
			reconnecting = true;
			send_message(MESSAGE_RECONNECTING, NULL, 0);
			return;
		}
	}
}

/* Every message of the library's; none is kept. The one after a completed TLS
 * handshake comes before anything is sent over the connection. */
static void progress_callback(void *context, int level, const char *format, ...)
{
	(void)context;
	(void)level;
	refuse_known_failure(format);
	report_loss(format);
	if (connection_checked || !vpn || !openconnect_get_cstp_cipher(vpn))
		return;
	connection_checked = true;
	if (callback_decides() && !certificate_accepted)
		finish(STATUS_CERTIFICATE_REJECTED);
	if (!reached) {
		reached = true;
		send_message(MESSAGE_REACHED, NULL, 0);
	}
}

/* Called before each connection. */
static void socket_callback(void *context, int socket)
{
	(void)context;
	connection_checked = false;
	certificate_accepted = false;
	if (!platform_bind(socket, start.address_size == 16, start.interface_index))
		finish(STATUS_INTERNAL);
}

static bool matches_pin(void)
{
	static const char DIGITS[] = "0123456789abcdef";
	char expected[sizeof("sha256:") + 2 * PIN_SIZE] = "sha256:";
	size_t at = strlen(expected);

	for (size_t byte = 0; byte < PIN_SIZE; byte++) {
		expected[at++] = DIGITS[start.pin[byte] >> 4];
		expected[at++] = DIGITS[start.pin[byte] & 15];
	}
	expected[at] = '\0';
	return openconnect_check_peer_cert_hash(vpn, expected) == 0;
}

static bool system_trusts_peer(void)
{
	struct der_certificate chain[CHAIN_MAX];
	struct oc_cert *certificates;
	int count = openconnect_get_peer_cert_chain(vpn, &certificates);
	bool trusted;

	if (count <= 0)
		return false;
	trusted = count <= CHAIN_MAX;
	for (int at = 0; trusted && at < count; at++) {
		chain[at].bytes = certificates[at].der_data;
		chain[at].length = (size_t)certificates[at].der_len;
	}
	trusted = trusted && platform_trusts(chain, (size_t)count, start.host);
	openconnect_free_peer_cert_chain(vpn, certificates);
	return trusted;
}

/* Called only when OpenSSL's check of the chain or the library's of the name
 * failed. */
static int certificate_callback(void *context, const char *reason)
{
	(void)context;
	(void)reason;
	if (callback_decides())
		certificate_accepted = start.trust == TRUST_PIN ? matches_pin() : system_trusts_peer();
	if (!certificate_accepted)
		finish(STATUS_CERTIFICATE_REJECTED);
	return 0;
}

/* Answers for the pinned host and port alone, with the pinned address. */
static int lookup_callback(void *context, const char *node, const char *service,
			   const struct addrinfo *hints, struct addrinfo **result)
{
	struct addrinfo numeric = *hints;
	char address[INET6_ADDRSTRLEN];
	char port[6];

	(void)context;
	snprintf(port, sizeof(port), "%u", (unsigned)start.port);
	if (!node || !service || !text_same(node, start.host) || strcmp(service, port) != 0)
		finish(STATUS_REDIRECTED);
	numeric.ai_family = start.address_size == 16 ? AF_INET6 : AF_INET;
	numeric.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	if (!inet_ntop(numeric.ai_family, start.address, address, sizeof(address)))
		finish(STATUS_INTERNAL);
	/* Not a lookup: both are numbers. The library frees the result. */
	return getaddrinfo(address, port, &numeric, result);
}

static enum field_type field_type(const struct oc_auth_form *form, const struct oc_form_opt *option)
{
	switch (option->type) {
	case OC_FORM_OPT_TEXT:
		return TYPE_TEXT;
	case OC_FORM_OPT_PASSWORD:
		return TYPE_PASSWORD;
	case OC_FORM_OPT_SELECT:
		return form->authgroup_opt && option == &form->authgroup_opt->form ? TYPE_GROUP : TYPE_OTHER;
	case OC_FORM_OPT_HIDDEN:
		return TYPE_HIDDEN;
	case OC_FORM_OPT_SSO_TOKEN:
	case OC_FORM_OPT_SSO_USER:
		return TYPE_WEB;
	default:
		return TYPE_OTHER;
	}
}

static void fill(struct oc_form_opt *option, const char *value)
{
	if (openconnect_set_option_value(option, value) != 0)
		finish(STATUS_INTERNAL);
}

static void choose_group(struct oc_form_opt_select *list)
{
	/* More groups than any server has; a longer list is refused. */
	static struct group_choice choices[256];
	size_t count = list->nr_choices > 0 ? (size_t)list->nr_choices : 0;
	size_t chosen;

	if (count > sizeof(choices) / sizeof(choices[0]))
		finish(STATUS_GROUP_REFUSED);
	for (size_t at = 0; at < count; at++) {
		choices[at].name = list->choices[at]->name;
		choices[at].label = list->choices[at]->label;
	}
	chosen = group_find(choices, count, start.group);
	if (chosen == count)
		finish(STATUS_GROUP_REFUSED);
	fill(&list->form, choices[chosen].name);
}

static int form_callback(void *context, struct oc_auth_form *source)
{
	struct oc_form_opt *options[FORM_FIELDS_MAX];
	struct form form = { .id = source->auth_id ? source->auth_id : "", .has_error = source->error };
	struct form_decision decision;

	(void)context;
	for (struct oc_form_opt *option = source->opts; option; option = option->next) {
		struct form_field *field = &form.fields[form.count];

		if (form.count == FORM_FIELDS_MAX || !option->name)
			finish(STATUS_FIELD_REFUSED);
		field->type = field_type(source, option);
		field->name = option->name;
		field->unused = option->flags & OC_FORM_OPT_IGNORE;
		options[form.count++] = option;
	}
	form_decide(&sign_in_state, &form, &decision);
	if (decision.action == FORM_REFUSE)
		finish(decision.refusal);
	for (size_t at = 0; at < form.count; at++) {
		switch (decision.answers[at]) {
		case ANSWER_USERNAME:
			fill(options[at], start.username);
			break;
		case ANSWER_PASSWORD:
			fill(options[at], start.password);
			wipe(start.password, sizeof(start.password));
			break;
		case ANSWER_CODE:
			fill(options[at], start.code);
			wipe(start.code, sizeof(start.code));
			break;
		case ANSWER_GROUP:
			choose_group(source->authgroup_opt);
			break;
		case ANSWER_NONE:
			break;
		}
	}
	return decision.action == FORM_CHOOSE_GROUP ? OC_FORM_RESULT_NEWGROUP : OC_FORM_RESULT_OK;
}

/* The library already listens for the browser when it calls this. */
static int browser_callback(struct openconnect_info *vpninfo, const char *url, void *context)
{
	(void)vpninfo;
	(void)context;
	if (start.sign_in != SIGN_IN_BROWSER || page_reported || !url || !report_sign_in(&report, url))
		finish(STATUS_WEB_SIGN_IN_UNSUPPORTED);
	page_reported = true;
	send_message(MESSAGE_REPORT, report.text, report.length);
	return 0;
}

static void report_addresses(const struct oc_ip_info *settings)
{
	const char *address = settings->addr6;
	const char *network = settings->netmask6;

	report_value(&report, "INTERNAL_IP4_ADDRESS", settings->addr);
	if (address) {
		report_value(&report, "INTERNAL_IP6_ADDRESS", address);
	} else if (network && strchr(network, '/')) {
		/* The address and its prefix length in one. */
		report_open(&report, "INTERNAL_IP6_ADDRESS");
		report_part(&report, network, (size_t)(strchr(network, '/') - network));
		report_close(&report);
	}
}

static void report_names(const struct oc_ip_info *settings)
{
	const size_t servers = sizeof(settings->dns) / sizeof(settings->dns[0]);

	report_value(&report, "CISCO_DEF_DOMAIN", settings->domain);
	if (settings->dns[0]) {
		report_open(&report, "INTERNAL_IP4_DNS");
		for (size_t at = 0; at < servers && settings->dns[at]; at++) {
			if (at)
				report_part(&report, " ", 1);
			report_part(&report, settings->dns[at], strlen(settings->dns[at]));
		}
		report_close(&report);
	}
	if (settings->split_dns) {
		report_open(&report, "CISCO_SPLIT_DNS");
		for (const struct oc_split_include *name = settings->split_dns; name; name = name->next) {
			report_part(&report, name->route, strlen(name->route));
			if (name->next)
				report_part(&report, ",", 1);
		}
		report_close(&report);
	}
}

static void report_routes(const struct oc_split_include *routes, const char *ipv4_name, const char *ipv6_name)
{
	struct route_counts counts = { 0, 0 };

	for (; routes; routes = routes->next)
		route_count(&counts, routes->route);
	if (counts.ipv4)
		report_number(&report, ipv4_name, counts.ipv4);
	if (counts.ipv6)
		report_number(&report, ipv6_name, counts.ipv6);
}

/* What the server assigned, under the names openconnect's script interface has
 * for it. Of the banner and the proxy script only the length goes further. */
static void report_settings(const struct oc_ip_info *settings, const struct oc_vpn_option *options)
{
	const char *banner = NULL;

	report_tunnel(&report);
	report_addresses(settings);
	report_number(&report, "INTERNAL_IP4_MTU", settings->mtu > 0 ? (size_t)settings->mtu : 0);
	report_names(settings);
	report_routes(settings->split_includes, "CISCO_SPLIT_INC", "CISCO_IPV6_SPLIT_INC");
	report_routes(settings->split_excludes, "CISCO_SPLIT_EXC", "CISCO_IPV6_SPLIT_EXC");
	if (settings->proxy_pac)
		report_number(&report, "CISCO_PROXY_PAC", strlen(settings->proxy_pac));
	for (; options; options = options->next) {
		if (strcmp(options->option, "X-CSTP-Banner") == 0)
			banner = options->value;
	}
	if (banner)
		report_number(&report, "CISCO_BANNER", banner_length(banner));
	if (report.failed)
		finish(STATUS_SETTINGS_REFUSED);
}

/* The library asks for a tunnel device: it gets the packet connection. */
static void tunnel_callback(void *context)
{
	const struct oc_ip_info *settings;
	const struct oc_vpn_option *options;

	(void)context;
	if (openconnect_get_ip_info(vpn, &settings, &options, NULL) != 0)
		finish(STATUS_INTERNAL);
	report_settings(settings, options);
	send_message(MESSAGE_REPORT, report.text, report.length);
	tunnel_reported = true;
	if (openconnect_setup_tun_fd(vpn, packet_channel()) != 0)
		finish(STATUS_INTERNAL);
}

/* Called after each reconnect of a tunnel. */
static void reconnected_callback(void *context)
{
	(void)context;
	if (!reconnecting)
		return;
	reconnecting = false;
	send_message(MESSAGE_RECONNECTED, NULL, 0);
}

static bool set_trust(void)
{
	/* Never OpenSSL's built-in paths, and never a certificate that is only for
	 * clients. On Windows platform_trusts() asks for the same. */
	openconnect_set_system_trust(vpn, 0);
	if (openconnect_require_server_usage(vpn) != 0)
		return false;
	if (start.trust == TRUST_CA)
		return openconnect_set_ca_pem(vpn, start.ca) == 0;
	if (start.trust == TRUST_SYSTEM && platform_authorities())
		return openconnect_set_cafile(vpn, platform_authorities()) == 0;
	return true;
}

static bool set_server(void)
{
	static const char *const NAMES[] = {
		[PROTOCOL_ANYCONNECT] = "anyconnect",
		[PROTOCOL_GLOBALPROTECT] = "gp",
		[PROTOCOL_FORTINET] = "fortinet",
	};
	char url[sizeof(start.host) + sizeof(start.path) + 32];
	bool literal = strchr(start.host, ':');
	/* GlobalProtect's portal only lists gateways, on other servers. */
	const char *path = start.protocol == PROTOCOL_GLOBALPROTECT ? "gateway" : start.path;
	int length = snprintf(url, sizeof(url), "https://%s%s%s:%u/%s", literal ? "[" : "", start.host,
			      literal ? "]" : "", (unsigned)start.port, path);

	return length > 0 && (size_t)length < sizeof(url) &&
	       openconnect_set_protocol(vpn, NAMES[start.protocol]) == 0 && openconnect_parse_url(vpn, url) == 0;
}

static bool configure(void)
{
	/* No HTTP sign-in: it would offer this account's own identity, and NTLM
	 * starts a program. The browser callback below turns it off as well. No
	 * DTLS or ESP, and no compression. */
	if (openconnect_set_http_auth(vpn, "") != 0 || openconnect_disable_dtls(vpn) != 0 ||
	    openconnect_set_compression_mode(vpn, OC_COMPRESSION_MODE_NONE) != 0 ||
	    openconnect_set_localname(vpn, LOCAL_NAME) != 0 || !set_trust() || !set_server())
		return false;
	if (start.certificate[0] && openconnect_set_client_cert_pem(vpn, start.certificate, start.key) != 0)
		return false;
	wipe(start.key, sizeof(start.key));
	if (start.sign_in != SIGN_IN_BROWSER)
		openconnect_disable_external_auth(vpn);
	openconnect_set_loglevel(vpn, PRG_INFO);
	openconnect_set_reqmtu(vpn, (int)start.mtu);
	openconnect_set_dpd(vpn, DEAD_PEER_SECONDS);
	openconnect_set_protect_socket_handler(vpn, socket_callback);
	openconnect_override_getaddrinfo(vpn, lookup_callback);
	openconnect_set_external_browser_callback(vpn, browser_callback);
	openconnect_set_setup_tun_handler(vpn, tunnel_callback);
	openconnect_set_reconnected_handler(vpn, reconnected_callback);
	return true;
}

static void create_library(void)
{
	if (openconnect_init_ssl() != 0)
		finish(STATUS_INTERNAL);
	vpn = openconnect_vpninfo_new(USER_AGENT, certificate_callback, NULL, form_callback, progress_callback, NULL);
	if (!vpn || openconnect_require_modern_tls(vpn) != 0)
		finish(STATUS_INTERNAL);
	command_socket = (intptr_t)openconnect_setup_cmd_pipe(vpn);
	if (command_socket < 0)
		finish(STATUS_INTERNAL);
}

/* Why no tunnel came up, once the library gave up. */
static enum status failure(void)
{
	const struct oc_ip_info *settings;

	if (atomic_load(&stop_requested))
		return STATUS_STOPPED;
	if (reached)
		return STATUS_SIGN_IN_ENDED;
	/* The library notes the address it connected to, before TLS. */
	if (openconnect_get_ip_info(vpn, &settings, NULL, NULL) == 0 && settings->gateway_addr)
		return STATUS_TLS_FAILED;
	return STATUS_UNREACHABLE;
}

_Noreturn void helper_run(void)
{
	read_start();
	sign_in_state.protocol = start.protocol;
	sign_in_state.sign_in = start.sign_in;
	create_library();
	if (!platform_start_thread(watch_service))
		finish(STATUS_INTERNAL);
	if (!platform_confine())
		finish(STATUS_NOT_CONFINED);
	if (!configure())
		finish(STATUS_INTERNAL);
	if (openconnect_obtain_cookie(vpn) != 0 || openconnect_make_cstp_connection(vpn) != 0)
		finish(failure());
	openconnect_mainloop(vpn, RECONNECT_SECONDS, RECONNECT_INTERVAL_MIN);
	/* Wipes the session's cookie. */
	openconnect_vpninfo_free(vpn);
	finish(atomic_load(&stop_requested) ? STATUS_STOPPED : STATUS_SESSION_ENDED);
}
