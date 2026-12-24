/* What a server's sign-in form gets, decided by the name and type of each field
 * and never by its place. A field with no known meaning refuses the whole form
 * before anything is sent. */
#ifndef MASTERVPN_OPENCONNECT_FORMS_H
#define MASTERVPN_OPENCONNECT_FORMS_H

#include "channel.h"

#include <stdbool.h>
#include <stddef.h>

#define FORM_FIELDS_MAX 32u
/* A server that keeps asking without wanting anything is refused. */
#define FORMS_MAX 10u

enum field_type {
	TYPE_TEXT,
	TYPE_PASSWORD,
	TYPE_GROUP, /* the list of groups */
	TYPE_HIDDEN,
	TYPE_WEB, /* what a web sign-in brings; the library fills it in */
	TYPE_OTHER,
};

struct form_field {
	enum field_type type;
	const char *name;
	/* The library leaves it out for the group that was chosen. */
	bool unused;
};

struct form {
	const char *id;
	bool has_error;
	size_t count;
	struct form_field fields[FORM_FIELDS_MAX];
};

enum answer { ANSWER_NONE, ANSWER_USERNAME, ANSWER_PASSWORD, ANSWER_CODE, ANSWER_GROUP };

enum form_action {
	/* Fill in `answers` and send the form. */
	FORM_SEND,
	/* Only choose the group: the server's form for it comes next. */
	FORM_CHOOSE_GROUP,
	FORM_REFUSE,
};

struct sign_in_state {
	uint32_t protocol;
	uint32_t sign_in;
	bool password_sent;
	bool code_sent;
	bool web_done;
	bool group_chosen;
	unsigned forms;
};

struct form_decision {
	enum form_action action;
	enum status refusal;
	enum answer answers[FORM_FIELDS_MAX];
};

void form_decide(struct sign_in_state *state, const struct form *form, struct form_decision *decision);

/* The index of the choice for `group`, or `count` when there is none. A choice
 * matches by its whole label, in any case, or its exact name. Without a group
 * only a list with a single choice has one. */
struct group_choice {
	const char *name;
	const char *label;
};
size_t group_find(const struct group_choice *choices, size_t count, const char *group);

#endif
