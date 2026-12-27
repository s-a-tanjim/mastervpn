/* The text of a REPORT (channel.h, section 4). */
#ifndef MASTERVPN_OPENCONNECT_REPORT_H
#define MASTERVPN_OPENCONNECT_REPORT_H

#include "channel.h"

struct report {
	/* A value was not one line, or it all does not fit. */
	bool failed;
	size_t length;
	char text[REPORT_MAX];
};

/* False when the address cannot be one line of at most URL_MAX_BYTES. */
bool report_sign_in(struct report *report, const char *url);

void report_tunnel(struct report *report);
/* One line; a NULL or empty value has none. */
void report_value(struct report *report, const char *name, const char *value);
void report_number(struct report *report, const char *name, size_t value);
/* A line made of parts: the name, each part, the end. */
void report_open(struct report *report, const char *name);
void report_part(struct report *report, const char *text, size_t length);
void report_close(struct report *report);

/* How many of the server's routes each family has. Those that cannot be read
 * are not counted, as in openconnect's own script interface. */
struct route_counts {
	size_t ipv4;
	size_t ipv6;
};
void route_count(struct route_counts *counts, const char *route);

/* The length of a banner once its %XX are decoded. */
size_t banner_length(const char *banner);

#endif
