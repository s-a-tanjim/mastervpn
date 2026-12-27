#include "report.h"
#include "text.h"

#include <stdio.h>
#include <string.h>

static void append(struct report *report, const char *text, size_t length)
{
	if (report->failed || length > sizeof(report->text) - report->length) {
		report->failed = true;
		return;
	}
	memcpy(report->text + report->length, text, length);
	report->length += length;
}

static void begin(struct report *report, const char *kind)
{
	report->failed = false;
	report->length = 0;
	append(report, kind, strlen(kind));
	append(report, "\n", 1);
}

bool report_sign_in(struct report *report, const char *url)
{
	size_t length = strlen(url);

	if (length == 0 || length > URL_MAX_BYTES)
		return false;
	begin(report, "sign-in");
	report_part(report, url, length);
	report_close(report);
	return !report->failed;
}

void report_tunnel(struct report *report)
{
	begin(report, "tunnel");
}

void report_open(struct report *report, const char *name)
{
	append(report, name, strlen(name));
	append(report, "=", 1);
}

void report_part(struct report *report, const char *text, size_t length)
{
	if (!text_is_one_line(text, length))
		report->failed = true;
	append(report, text, length);
}

void report_close(struct report *report)
{
	append(report, "\n", 1);
}

void report_value(struct report *report, const char *name, const char *value)
{
	if (!value || !*value)
		return;
	report_open(report, name);
	report_part(report, value, strlen(value));
	report_close(report);
}

void report_number(struct report *report, const char *name, size_t value)
{
	char text[24];

	snprintf(text, sizeof(text), "%zu", value);
	report_value(report, name, text);
}

/* Reads a decimal number of at most `largest`. NULL when there is none. */
static const char *read_number(const char *text, unsigned largest, unsigned *value)
{
	const char *start = text;

	for (*value = 0; *text >= '0' && *text <= '9'; text++) {
		*value = *value * 10 + (unsigned)(*text - '0');
		if (*value > largest)
			return NULL;
	}
	return text == start ? NULL : text;
}

/* Reads a dotted quad. NULL when there is none. */
static const char *read_ipv4(const char *text, uint32_t *address)
{
	*address = 0;
	for (int part = 0; part < 4; part++) {
		unsigned byte;

		if (part && *text++ != '.')
			return NULL;
		text = read_number(text, 255, &byte);
		if (!text)
			return NULL;
		*address = *address << 8 | byte;
	}
	return text;
}

static bool at_end(const char *text)
{
	return *text == '\0' || *text == ' ' || *text == '\t';
}

static bool prefix_ok(const char *text, unsigned longest)
{
	unsigned prefix;
	const char *end = read_number(text, longest, &prefix);

	return end && at_end(end);
}

/* A mask whose ones all come first. */
static bool ipv4_mask_ok(const char *text)
{
	uint32_t mask;
	const char *end = read_ipv4(text, &mask);

	return end && at_end(end) && (~mask & (~mask + 1)) == 0;
}

void route_count(struct route_counts *counts, const char *route)
{
	const char *slash = strchr(route, '/');

	if (strchr(route, ':')) {
		if (!slash || prefix_ok(slash + 1, 128) || strchr(slash + 1, ':'))
			counts->ipv6++;
	} else {
		uint32_t address;
		const char *end = read_ipv4(route, &address);

		if (end && (slash ? end == slash && (prefix_ok(slash + 1, 32) || ipv4_mask_ok(slash + 1))
				  : at_end(end)))
			counts->ipv4++;
	}
}

static bool is_hex(char digit)
{
	return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f') || (digit >= 'A' && digit <= 'F');
}

size_t banner_length(const char *banner)
{
	size_t length = 0;

	while (*banner) {
		if (banner[0] == '%' && is_hex(banner[1]) && is_hex(banner[2]))
			banner += 3;
		else
			banner++;
		length++;
	}
	return length;
}
