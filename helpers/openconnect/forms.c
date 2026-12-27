#include "forms.h"
#include "text.h"

#include <string.h>

/* The fields that take something, by protocol, as libopenconnect 9.21 names
 * them (auth.c, auth-globalprotect.c, fortinet.c) and ocserv and Cisco's own
 * servers do for AnyConnect. */
struct known_field {
	enum protocol protocol;
	enum field_type type;
	const char *form; /* NULL: in any form */
	const char *name;
	enum answer answer;
	/* The same field in a later form asks for the code. */
	bool then_code;
};

static const struct known_field KNOWN[] = {
	{ PROTOCOL_ANYCONNECT, TYPE_TEXT, NULL, "username", ANSWER_USERNAME, false },
	{ PROTOCOL_ANYCONNECT, TYPE_TEXT, NULL, "user", ANSWER_USERNAME, false },
	{ PROTOCOL_ANYCONNECT, TYPE_TEXT, NULL, "uname", ANSWER_USERNAME, false },
	/* ocserv asks for a one-time code under the password's name. */
	{ PROTOCOL_ANYCONNECT, TYPE_PASSWORD, NULL, "password", ANSWER_PASSWORD, true },
	{ PROTOCOL_ANYCONNECT, TYPE_PASSWORD, NULL, "secondary_password", ANSWER_CODE, false },
	{ PROTOCOL_ANYCONNECT, TYPE_PASSWORD, NULL, "answer", ANSWER_CODE, false },

	{ PROTOCOL_GLOBALPROTECT, TYPE_TEXT, "_login", "user", ANSWER_USERNAME, false },
	{ PROTOCOL_GLOBALPROTECT, TYPE_PASSWORD, "_login", "passwd", ANSWER_PASSWORD, false },
	{ PROTOCOL_GLOBALPROTECT, TYPE_PASSWORD, "_challenge", "passwd", ANSWER_CODE, false },

	{ PROTOCOL_FORTINET, TYPE_TEXT, "_login", "username", ANSWER_USERNAME, false },
	{ PROTOCOL_FORTINET, TYPE_PASSWORD, "_login", "credential", ANSWER_PASSWORD, false },
	{ PROTOCOL_FORTINET, TYPE_PASSWORD, "_challenge", "code", ANSWER_CODE, false },
	/* The second step as a page of its own, which has no id. */
	{ PROTOCOL_FORTINET, TYPE_PASSWORD, "unknown", "credential", ANSWER_CODE, false },
};

static const struct known_field *find(uint32_t protocol, const char *form, const struct form_field *field)
{
	for (size_t at = 0; at < sizeof(KNOWN) / sizeof(KNOWN[0]); at++) {
		const struct known_field *known = &KNOWN[at];

		if (known->protocol == protocol && known->type == field->type &&
		    (!known->form || strcmp(known->form, form) == 0) && strcmp(known->name, field->name) == 0)
			return known;
	}
	return NULL;
}

/* What this form sends so far. */
struct sent {
	bool username;
	bool password;
	bool code;
	bool web;
	bool group;
};

/* The answer for a text or password field; false refuses the form. */
static bool answer_field(const struct sign_in_state *state, const char *form, const struct form_field *field,
			 struct sent *sent, enum answer *answer, enum status *refusal)
{
	bool has_password = state->sign_in == SIGN_IN_PASSWORD || state->sign_in == SIGN_IN_PASSWORD_AND_CODE;
	const struct known_field *known = find(state->protocol, form, field);

	if (!known) {
		*refusal = STATUS_FIELD_REFUSED;
		return false;
	}
	*refusal = STATUS_SIGN_IN_REFUSED;
	*answer = known->answer;
	if (*answer == ANSWER_PASSWORD && state->password_sent && known->then_code)
		*answer = ANSWER_CODE;
	switch (*answer) {
	case ANSWER_USERNAME:
		if (!has_password || sent->username)
			return false;
		sent->username = true;
		return true;
	case ANSWER_PASSWORD:
		if (!has_password || state->password_sent || sent->password)
			return false;
		sent->password = true;
		return true;
	case ANSWER_CODE:
		if (state->sign_in != SIGN_IN_PASSWORD_AND_CODE || state->code_sent || sent->code)
			return false;
		sent->code = true;
		return true;
	default:
		return false;
	}
}

static bool decide(const struct sign_in_state *state, const struct form *form, struct sent *sent,
		   enum answer *answers, enum status *refusal)
{
	*refusal = STATUS_SIGN_IN_REFUSED;
	if (state->forms >= FORMS_MAX || (form->has_error && (state->password_sent || state->code_sent)))
		return false;
	for (size_t at = 0; at < form->count; at++) {
		const struct form_field *field = &form->fields[at];

		answers[at] = ANSWER_NONE;
		if (field->unused)
			continue;
		switch (field->type) {
		case TYPE_HIDDEN:
			break;
		case TYPE_TEXT:
		case TYPE_PASSWORD:
			if (!answer_field(state, form->id, field, sent, &answers[at], refusal))
				return false;
			break;
		case TYPE_GROUP:
			if (sent->group) {
				*refusal = STATUS_FIELD_REFUSED;
				return false;
			}
			sent->group = true;
			answers[at] = ANSWER_GROUP;
			break;
		case TYPE_WEB:
			if (state->sign_in != SIGN_IN_BROWSER) {
				*refusal = STATUS_WEB_SIGN_IN_UNSUPPORTED;
				return false;
			}
			if (state->web_done) {
				*refusal = STATUS_SIGN_IN_REFUSED;
				return false;
			}
			sent->web = true;
			break;
		default:
			*refusal = STATUS_FIELD_REFUSED;
			return false;
		}
	}
	return true;
}

void form_decide(struct sign_in_state *state, const struct form *form, struct form_decision *decision)
{
	struct sent sent = { 0 };

	memset(decision, 0, sizeof(*decision));
	/* The group comes first: another one can bring other fields. */
	if (!state->group_chosen && state->forms < FORMS_MAX) {
		for (size_t at = 0; at < form->count; at++) {
			if (form->fields[at].type != TYPE_GROUP)
				continue;
			state->group_chosen = true;
			state->forms++;
			decision->action = FORM_CHOOSE_GROUP;
			decision->answers[at] = ANSWER_GROUP;
			return;
		}
	}
	if (!decide(state, form, &sent, decision->answers, &decision->refusal)) {
		memset(decision->answers, 0, sizeof(decision->answers));
		decision->action = FORM_REFUSE;
		return;
	}
	state->forms++;
	state->password_sent |= sent.password;
	state->code_sent |= sent.code;
	state->web_done |= sent.web;
	decision->action = FORM_SEND;
}

size_t group_find(const struct group_choice *choices, size_t count, const char *group)
{
	if (!*group)
		return count == 1 ? 0 : count;
	for (size_t at = 0; at < count; at++) {
		if (choices[at].name && strcmp(choices[at].name, group) == 0)
			return at;
	}
	for (size_t at = 0; at < count; at++) {
		if (choices[at].label && text_same(choices[at].label, group))
			return at;
	}
	return count;
}
