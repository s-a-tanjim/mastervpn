#include "channel.h"
#include "test.h"

#include <string.h>

/* A START under construction. */
struct message {
	unsigned char bytes[START_MAX + 64];
	size_t length;
	unsigned fields;
};

static struct message message;
static struct start start;

static void put(uint32_t value, size_t size)
{
	while (size--)
		message.bytes[message.length++] = (unsigned char)(value >> (8 * size));
}

static void begin(void)
{
	memset(&message, 0, sizeof(message));
	put(START_MAGIC, 4);
	put(CHANNEL_VERSION, 2);
	put(0, 2);
}

static void field(uint32_t id, const void *value, size_t length)
{
	put(id, 2);
	put(0, 2);
	put((uint32_t)length, 4);
	memcpy(message.bytes + message.length, value, length);
	message.length += length;
	message.bytes[7] = (unsigned char)++message.fields;
}

static void field_number(uint32_t id, uint32_t value, size_t size)
{
	put(id, 2);
	put(0, 2);
	put((uint32_t)size, 4);
	put(value, size);
	message.bytes[7] = (unsigned char)++message.fields;
}

static void field_text(uint32_t id, const char *value)
{
	field(id, value, strlen(value));
}

/* Reads from a block of exactly the message's size, so that the address
 * sanitizer sees any read past its end. */
static bool accepted_part(size_t length, enum status *refusal)
{
	unsigned char *copy = malloc(length ? length : 1);
	bool valid;

	CHECK(copy);
	memcpy(copy, message.bytes, length);
	valid = start_read(copy, length, &start, refusal);
	free(copy);
	return valid;
}

static bool accepted(void)
{
	enum status refusal;
	bool valid = accepted_part(message.length, &refusal);

	CHECK(valid || refusal == STATUS_BAD_MESSAGE);
	return valid;
}

static bool is_wiped(void)
{
	const unsigned char *bytes = (const unsigned char *)&start;

	for (size_t at = 0; at < sizeof(start); at++) {
		if (bytes[at])
			return false;
	}
	return true;
}

/* The fields that are always there, with room to leave out or replace one. */
struct options {
	uint32_t protocol, sign_in, trust;
	const char *host, *path, *group, *username, *password, *code, *ca, *certificate, *key;
	const void *address, *pin;
	size_t address_size;
	uint32_t port, interface_index, mtu;
};

static const unsigned char IPV4[4] = { 192, 0, 2, 1 };
static const unsigned char PIN[PIN_SIZE] = { 0xAB };

static struct options usual(void)
{
	return (struct options){
		.protocol = PROTOCOL_ANYCONNECT,
		.host = "vpn.example.com",
		.port = 443,
		.address = IPV4,
		.address_size = sizeof(IPV4),
		.interface_index = 7,
		.mtu = 1400,
		.sign_in = SIGN_IN_PASSWORD,
		.username = "alice",
		.password = "secret",
		.trust = TRUST_SYSTEM,
	};
}

static void build(const struct options *options)
{
	begin();
	field_number(1, options->protocol, 1);
	if (options->host)
		field_text(2, options->host);
	field_number(3, options->port, 2);
	if (options->path)
		field_text(4, options->path);
	field(5, options->address, options->address_size);
	field_number(6, options->interface_index, 4);
	field_number(7, options->mtu, 2);
	field_number(8, options->sign_in, 1);
	if (options->group)
		field_text(9, options->group);
	if (options->username)
		field_text(10, options->username);
	if (options->password)
		field_text(11, options->password);
	if (options->code)
		field_text(12, options->code);
	field_number(13, options->trust, 1);
	if (options->ca)
		field_text(14, options->ca);
	if (options->pin)
		field(15, options->pin, PIN_SIZE);
	if (options->certificate)
		field_text(16, options->certificate);
	if (options->key)
		field_text(17, options->key);
}

static bool takes(struct options options)
{
	build(&options);
	return accepted();
}

static void test_header(void)
{
	unsigned char bytes[HEADER_SIZE];
	struct header header;

	header_write(bytes, MESSAGE_REPORT, 0x01020304);
	CHECK(memcmp(bytes, "\x00\x11\x00\x00\x01\x02\x03\x04", HEADER_SIZE) == 0);
	CHECK(header_read(bytes, &header));
	CHECK(header.type == MESSAGE_REPORT && header.length == 0x01020304);
	bytes[3] = 1;
	CHECK(!header_read(bytes, &header));
}

static void test_values_arrive(void)
{
	static const unsigned char ipv6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };
	struct options options = usual();

	options.path = "a/b";
	options.group = "Staff";
	options.sign_in = SIGN_IN_PASSWORD_AND_CODE;
	options.code = "123456";
	options.trust = TRUST_PIN;
	options.pin = PIN;
	options.address = ipv6;
	options.address_size = sizeof(ipv6);
	CHECK(takes(options));
	CHECK(start.protocol == PROTOCOL_ANYCONNECT && start.port == 443 && start.interface_index == 7);
	CHECK(start.mtu == 1400 && start.sign_in == SIGN_IN_PASSWORD_AND_CODE && start.trust == TRUST_PIN);
	CHECK(start.address_size == 16 && memcmp(start.address, ipv6, 16) == 0);
	CHECK(memcmp(start.pin, PIN, PIN_SIZE) == 0);
	CHECK(strcmp(start.host, "vpn.example.com") == 0 && strcmp(start.path, "a/b") == 0);
	CHECK(strcmp(start.group, "Staff") == 0 && strcmp(start.username, "alice") == 0);
	CHECK(strcmp(start.password, "secret") == 0 && strcmp(start.code, "123456") == 0);
	CHECK(!start.ca[0] && !start.certificate[0] && !start.key[0]);
}

static void test_cut_short_and_longer(void)
{
	struct options options = usual();
	enum status refusal;
	size_t whole;

	build(&options);
	whole = message.length;
	CHECK(accepted_part(whole, &refusal));
	for (size_t length = 0; length < whole; length++) {
		CHECK(!accepted_part(length, &refusal) && refusal == STATUS_BAD_MESSAGE);
		CHECK(is_wiped());
	}
	message.length = whole + 1;
	CHECK(!accepted() && is_wiped());
}

static void test_envelope(void)
{
	struct options options = usual();
	enum status refusal;

	build(&options);
	message.bytes[0] ^= 1;
	CHECK(!accepted());
	build(&options);
	message.bytes[5]++;
	CHECK(!accepted_part(message.length, &refusal) && refusal == STATUS_BAD_VERSION);
	build(&options);
	message.bytes[7]++;
	CHECK(!accepted());
	build(&options);
	message.bytes[7]--;
	CHECK(!accepted());
	/* The second field of the first field's head. */
	build(&options);
	message.bytes[11] = 1;
	CHECK(!accepted());
	/* A length that would wrap around. */
	build(&options);
	memset(message.bytes + 12, 0xFF, 4);
	CHECK(!accepted());
	begin();
	CHECK(!accepted());
}

static void test_order(void)
{
	struct options options = usual();

	/* Twice the same field. */
	build(&options);
	field_number(13, TRUST_SYSTEM, 1);
	CHECK(!accepted());
	/* An earlier one after a later one. */
	build(&options);
	field_text(9, "Staff");
	CHECK(!accepted());
	/* Unknown ones. */
	build(&options);
	field_text(18, "x");
	CHECK(!accepted());
	begin();
	field_text(0, "x");
	CHECK(!accepted());
}

static void test_ranges(void)
{
	struct options options;

#define REFUSES(member, value)                \
	do {                                  \
		options = usual();            \
		options.member = value;       \
		CHECK(!takes(options));       \
	} while (0)
	REFUSES(protocol, 0);
	REFUSES(protocol, 4);
	REFUSES(port, 0);
	REFUSES(interface_index, 0);
	REFUSES(mtu, MTU_MIN - 1);
	REFUSES(mtu, MTU_MAX + 1);
	REFUSES(sign_in, 0);
	REFUSES(sign_in, 5);
	REFUSES(trust, 0);
	REFUSES(trust, 4);
	REFUSES(host, NULL);
	REFUSES(host, "");
	REFUSES(host, "vpn.example.com/path");
	REFUSES(host, "user@vpn.example.com");
	REFUSES(host, "vpn.example.com:443");
	REFUSES(path, "a?b");
	REFUSES(path, "a b");
	REFUSES(username, "");
	REFUSES(username, "a\nb");
	REFUSES(username, "a\xC2\x85" "b");
	REFUSES(username, "\xFF");
	REFUSES(username, "\xC0\xAF");
	REFUSES(username, "\xED\xA0\x80");
	REFUSES(username, "\xE2\x82");
#undef REFUSES
	options = usual();
	options.username = "J\xC3\xBCrgen \xF0\x9F\x98\x80";
	CHECK(takes(options));
	options.host = "2001:db8::1";
	CHECK(takes(options));
	options.address_size = 3;
	CHECK(!takes(options));
}

static void test_address_sizes(void)
{
	static const unsigned char bytes[17] = { 192 };
	struct options options = usual();

	options.address = bytes;
	for (options.address_size = 0; options.address_size <= sizeof(bytes); options.address_size++)
		CHECK(takes(options) == (options.address_size == 4 || options.address_size == 16));
}

/* Each length at its limit and one above. */
static void test_lengths(void)
{
	static char text[CA_MAX + 2];
	struct options options;

#define LIMIT(member, longest)                           \
	do {                                             \
		memset(text, 'a', sizeof(text));         \
		text[longest] = '\0';                    \
		options.member = text;                   \
		CHECK(takes(options));                   \
		CHECK(strlen(start.member) == longest);  \
		text[longest] = 'a';                     \
		text[(longest) + 1] = '\0';              \
		CHECK(!takes(options) && is_wiped());    \
	} while (0)
	options = usual();
	LIMIT(host, HOST_MAX);
	options = usual();
	LIMIT(path, TEXT_MAX);
	options = usual();
	LIMIT(group, TEXT_MAX);
	options = usual();
	LIMIT(username, TEXT_MAX);
	options = usual();
	LIMIT(password, TEXT_MAX);
	options = usual();
	options.sign_in = SIGN_IN_PASSWORD_AND_CODE;
	LIMIT(code, TEXT_MAX);
	options = usual();
	options.trust = TRUST_CA;
	LIMIT(ca, CA_MAX);
	options = usual();
	options.key = "k";
	LIMIT(certificate, CERTIFICATE_MAX);
	options = usual();
	options.certificate = "c";
	LIMIT(key, KEY_MAX);
#undef LIMIT
}

static void test_embedded_nul(void)
{
	struct options options = usual();

	build(&options);
	/* "alice" becomes "al\0ce". */
	for (size_t at = 0; at + 5 <= message.length; at++) {
		if (memcmp(message.bytes + at, "alice", 5) == 0)
			message.bytes[at + 2] = 0;
	}
	CHECK(!accepted() && is_wiped());
	options.trust = TRUST_CA;
	options.ca = "-----BEGIN";
	build(&options);
	message.bytes[message.length - 1] = 0;
	CHECK(!accepted());
	message.bytes[message.length - 1] = 0x80;
	CHECK(!accepted());
	message.bytes[message.length - 1] = '\n';
	CHECK(accepted());
}

static void test_combinations(void)
{
	struct options options;

	options = usual();
	options.password = NULL;
	CHECK(!takes(options));
	options = usual();
	options.code = "123456";
	CHECK(!takes(options));
	options.sign_in = SIGN_IN_PASSWORD_AND_CODE;
	CHECK(takes(options));
	options.code = NULL;
	CHECK(!takes(options));

	options = usual();
	options.certificate = "c";
	CHECK(!takes(options));
	options.key = "k";
	CHECK(takes(options));
	options.protocol = PROTOCOL_FORTINET;
	CHECK(!takes(options));
	options.certificate = NULL;
	CHECK(!takes(options));

	options = usual();
	options.sign_in = SIGN_IN_CERTIFICATE;
	CHECK(!takes(options));
	options.username = options.password = NULL;
	CHECK(!takes(options));
	options.certificate = "c";
	options.key = "k";
	CHECK(takes(options));
	options.sign_in = SIGN_IN_BROWSER;
	CHECK(!takes(options));
	options.certificate = options.key = NULL;
	CHECK(takes(options));
	options.protocol = PROTOCOL_GLOBALPROTECT;
	CHECK(!takes(options));

	options = usual();
	options.protocol = PROTOCOL_GLOBALPROTECT;
	CHECK(takes(options));
	options.group = "Staff";
	CHECK(!takes(options));
	options.group = NULL;
	options.path = "x";
	CHECK(!takes(options));

	options = usual();
	options.ca = "c";
	CHECK(!takes(options));
	options.trust = TRUST_CA;
	CHECK(takes(options));
	options.pin = PIN;
	CHECK(!takes(options));
	options.trust = TRUST_PIN;
	CHECK(!takes(options));
	options.ca = NULL;
	CHECK(takes(options));
}

int main(void)
{
	test_header();
	test_values_arrive();
	test_cut_short_and_longer();
	test_envelope();
	test_order();
	test_ranges();
	test_address_sizes();
	test_lengths();
	test_embedded_nul();
	test_combinations();
	puts("channel: ok");
	return 0;
}
