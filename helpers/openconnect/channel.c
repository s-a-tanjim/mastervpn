#include "channel.h"
#include "text.h"

#include <string.h>

enum field_id {
	FIELD_PROTOCOL = 1,
	FIELD_HOST,
	FIELD_PORT,
	FIELD_PATH,
	FIELD_ADDRESS,
	FIELD_INTERFACE,
	FIELD_MTU,
	FIELD_SIGN_IN,
	FIELD_GROUP,
	FIELD_USERNAME,
	FIELD_PASSWORD,
	FIELD_CODE,
	FIELD_TRUST,
	FIELD_CA,
	FIELD_PIN,
	FIELD_CERTIFICATE,
	FIELD_KEY,
	FIELD_END,
};

enum field_kind { KIND_NUMBER, KIND_TEXT, KIND_PEM, KIND_BYTES };

/* The length of a value, or for a number its size, and where it goes. */
struct field_rule {
	enum field_kind kind;
	uint32_t shortest;
	uint32_t longest;
	size_t offset;
	/* A number's range. */
	uint32_t smallest;
	uint32_t largest;
};

#define NUMBER(size, member, smallest, largest) \
	{ KIND_NUMBER, size, size, offsetof(struct start, member), smallest, largest }
#define TEXT(longest, member) \
	{ KIND_TEXT, 1, longest, offsetof(struct start, member), 0, 0 }
#define PEM(longest, member) \
	{ KIND_PEM, 1, longest, offsetof(struct start, member), 0, 0 }
#define BYTES(shortest, longest, member) \
	{ KIND_BYTES, shortest, longest, offsetof(struct start, member), 0, 0 }

static const struct field_rule RULES[FIELD_END] = {
	[FIELD_PROTOCOL] = NUMBER(1, protocol, PROTOCOL_ANYCONNECT, PROTOCOL_FORTINET),
	[FIELD_HOST] = TEXT(HOST_MAX, host),
	[FIELD_PORT] = NUMBER(2, port, 1, 65535),
	[FIELD_PATH] = TEXT(TEXT_MAX, path),
	[FIELD_ADDRESS] = BYTES(4, 16, address),
	[FIELD_INTERFACE] = NUMBER(4, interface_index, 1, UINT32_MAX),
	[FIELD_MTU] = NUMBER(2, mtu, MTU_MIN, MTU_MAX),
	[FIELD_SIGN_IN] = NUMBER(1, sign_in, SIGN_IN_PASSWORD, SIGN_IN_BROWSER),
	[FIELD_GROUP] = TEXT(TEXT_MAX, group),
	[FIELD_USERNAME] = TEXT(TEXT_MAX, username),
	[FIELD_PASSWORD] = TEXT(TEXT_MAX, password),
	[FIELD_CODE] = TEXT(TEXT_MAX, code),
	[FIELD_TRUST] = NUMBER(1, trust, TRUST_SYSTEM, TRUST_PIN),
	[FIELD_CA] = PEM(CA_MAX, ca),
	[FIELD_PIN] = BYTES(PIN_SIZE, PIN_SIZE, pin),
	[FIELD_CERTIFICATE] = PEM(CERTIFICATE_MAX, certificate),
	[FIELD_KEY] = PEM(KEY_MAX, key),
};

#define BIT(field) (1u << (field))
#define ALWAYS (BIT(FIELD_PROTOCOL) | BIT(FIELD_HOST) | BIT(FIELD_PORT) | BIT(FIELD_ADDRESS) | \
		BIT(FIELD_INTERFACE) | BIT(FIELD_MTU) | BIT(FIELD_SIGN_IN) | BIT(FIELD_TRUST))
#define IDENTITY (BIT(FIELD_CERTIFICATE) | BIT(FIELD_KEY))

/* What is left to read. */
struct cursor {
	const unsigned char *at;
	size_t left;
};

static uint32_t number(const unsigned char *bytes, size_t size)
{
	uint32_t value = 0;

	while (size--)
		value = value << 8 | *bytes++;
	return value;
}

static bool take(struct cursor *cursor, size_t size, const unsigned char **bytes)
{
	if (size > cursor->left)
		return false;
	*bytes = cursor->at;
	cursor->at += size;
	cursor->left -= size;
	return true;
}

bool header_read(const unsigned char bytes[HEADER_SIZE], struct header *header)
{
	header->type = (uint16_t)number(bytes, 2);
	header->length = number(bytes + 4, 4);
	return number(bytes + 2, 2) == 0;
}

void header_write(unsigned char bytes[HEADER_SIZE], enum message_type type, uint32_t length)
{
	memset(bytes, 0, HEADER_SIZE);
	bytes[0] = (unsigned char)((unsigned)type >> 8);
	bytes[1] = (unsigned char)type;
	bytes[4] = (unsigned char)(length >> 24);
	bytes[5] = (unsigned char)(length >> 16);
	bytes[6] = (unsigned char)(length >> 8);
	bytes[7] = (unsigned char)length;
}

static bool is_pem(const unsigned char *bytes, size_t length)
{
	for (size_t at = 0; at < length; at++) {
		unsigned char byte = bytes[at];

		if ((byte < 0x20 || byte > 0x7E) && byte != '\t' && byte != '\r' && byte != '\n')
			return false;
	}
	return true;
}

/* Whether the text has only digits, this punctuation and letters up to `last`. */
static bool only(const char *text, char last, const char *punctuation)
{
	for (; *text; text++) {
		char letter_from_a = (char)(*text | 0x20);
		bool letter = letter_from_a >= 'a' && letter_from_a <= last;
		bool digit = *text >= '0' && *text <= '9';

		if (!letter && !digit && !strchr(punctuation, *text))
			return false;
	}
	return true;
}

static bool store(const struct field_rule *rule, const unsigned char *value, size_t length, struct start *start)
{
	unsigned char *target = (unsigned char *)start + rule->offset;
	uint32_t parsed;

	switch (rule->kind) {
	case KIND_NUMBER:
		parsed = number(value, length);
		if (parsed < rule->smallest || parsed > rule->largest)
			return false;
		memcpy(target, &parsed, sizeof(parsed));
		return true;
	case KIND_TEXT:
		if (!text_is_one_line((const char *)value, length))
			return false;
		break;
	case KIND_PEM:
		if (!is_pem(value, length))
			return false;
		break;
	case KIND_BYTES:
		break;
	}
	/* `start` was zeroed, and text and PEM have room for the final NUL. */
	memcpy(target, value, length);
	return true;
}

/* Whether the fields that came belong together (section 3). */
static bool is_consistent(const struct start *start, uint32_t present)
{
	uint32_t allowed = ALWAYS;
	uint32_t needed = ALWAYS;

	if (start->protocol == PROTOCOL_ANYCONNECT)
		allowed |= BIT(FIELD_PATH) | BIT(FIELD_GROUP);
	else if (start->sign_in == SIGN_IN_CERTIFICATE || start->sign_in == SIGN_IN_BROWSER)
		return false;

	switch (start->sign_in) {
	case SIGN_IN_PASSWORD_AND_CODE:
		needed |= BIT(FIELD_CODE);
		/* fall through */
	case SIGN_IN_PASSWORD:
		needed |= BIT(FIELD_USERNAME) | BIT(FIELD_PASSWORD);
		if (start->protocol == PROTOCOL_ANYCONNECT && present & IDENTITY)
			needed |= IDENTITY;
		break;
	case SIGN_IN_CERTIFICATE:
		needed |= IDENTITY;
		break;
	default:
		break;
	}
	if (start->trust == TRUST_CA)
		needed |= BIT(FIELD_CA);
	if (start->trust == TRUST_PIN)
		needed |= BIT(FIELD_PIN);
	allowed |= needed;
	return (present & needed) == needed && (present & ~allowed) == 0;
}

static bool read_fields(struct cursor *cursor, uint32_t count, struct start *start)
{
	uint32_t present = 0;
	uint32_t last = 0;

	while (count--) {
		const unsigned char *head, *value;
		const struct field_rule *rule;
		uint32_t id, length;

		if (!take(cursor, 8, &head))
			return false;
		id = number(head, 2);
		length = number(head + 4, 4);
		if (id <= last || id >= FIELD_END || number(head + 2, 2) != 0)
			return false;
		rule = &RULES[id];
		if (length < rule->shortest || length > rule->longest)
			return false;
		if (!take(cursor, length, &value) || !store(rule, value, length, start))
			return false;
		if (id == FIELD_ADDRESS)
			start->address_size = length;
		present |= BIT(id);
		last = id;
	}
	return cursor->left == 0 && is_consistent(start, present) &&
	       (start->address_size == 4 || start->address_size == 16) &&
	       (strchr(start->host, ':') ? only(start->host, 'f', ":.") : only(start->host, 'z', "-._")) &&
	       only(start->path, 'z', "-._~/");
}

bool start_read(const unsigned char *body, size_t length, struct start *start, enum status *refusal)
{
	struct cursor cursor = { body, length };
	const unsigned char *head;

	memset(start, 0, sizeof(*start));
	*refusal = STATUS_BAD_MESSAGE;
	if (length > START_MAX || !take(&cursor, 8, &head) || number(head, 4) != START_MAGIC)
		return false;
	if (number(head + 4, 2) != CHANNEL_VERSION) {
		*refusal = STATUS_BAD_VERSION;
		return false;
	}
	if (read_fields(&cursor, number(head + 6, 2), start))
		return true;
	wipe(start, sizeof(*start));
	return false;
}
