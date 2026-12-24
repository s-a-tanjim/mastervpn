#include "forms.h"
#include "test.h"

#include <string.h>

static struct sign_in_state state;
static struct form form;
static struct form_decision decision;

static void sign_in(enum protocol protocol, enum sign_in kind)
{
	state = (struct sign_in_state){ .protocol = protocol, .sign_in = kind };
}

static void new_form(const char *id)
{
	form = (struct form){ .id = id };
}

static void add(enum field_type type, const char *name)
{
	form.fields[form.count++] = (struct form_field){ .type = type, .name = name };
}

static bool sends(void)
{
	form_decide(&state, &form, &decision);
	return decision.action == FORM_SEND;
}

/* A refused form gets no answer at all. */
static bool refuses(enum status status)
{
	form_decide(&state, &form, &decision);
	for (size_t at = 0; at < FORM_FIELDS_MAX; at++) {
		if (decision.action == FORM_REFUSE && decision.answers[at] != ANSWER_NONE)
			return false;
	}
	return decision.action == FORM_REFUSE && decision.refusal == status;
}

static void login_form(void)
{
	new_form("main");
	add(TYPE_TEXT, "username");
	add(TYPE_PASSWORD, "password");
}

static void test_order_does_not_matter(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD_AND_CODE);
	new_form("main");
	add(TYPE_PASSWORD, "secondary_password");
	add(TYPE_HIDDEN, "token");
	add(TYPE_PASSWORD, "password");
	add(TYPE_TEXT, "username");
	CHECK(sends());
	CHECK(decision.answers[0] == ANSWER_CODE && decision.answers[1] == ANSWER_NONE);
	CHECK(decision.answers[2] == ANSWER_PASSWORD && decision.answers[3] == ANSWER_USERNAME);
}

static void test_username_is_sent_once(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	login_form();
	add(TYPE_TEXT, "uname");
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
	new_form("main");
	add(TYPE_TEXT, "uname");
	CHECK(sends() && decision.answers[0] == ANSWER_USERNAME);
}

static void test_unknown_fields(void)
{
	static const struct {
		enum field_type type;
		const char *name;
	} FIELDS[] = {
		{ TYPE_TEXT, "email" },
		{ TYPE_TEXT, "" },
		{ TYPE_TEXT, "Username" },
		{ TYPE_TEXT, "password" }, /* a password that would be shown */
		{ TYPE_PASSWORD, "username" },
		{ TYPE_PASSWORD, "new_password" },
		{ TYPE_PASSWORD, "passwd" },
		{ TYPE_OTHER, "choice" },
	};

	for (size_t at = 0; at < sizeof(FIELDS) / sizeof(FIELDS[0]); at++) {
		sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
		login_form();
		add(FIELDS[at].type, FIELDS[at].name);
		CHECK(refuses(STATUS_FIELD_REFUSED));
		CHECK(!state.password_sent);
	}
	/* The same field, left out for this group. */
	form.fields[form.count - 1].unused = true;
	CHECK(sends());
}

static void test_secrets_are_sent_once(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	login_form();
	add(TYPE_PASSWORD, "password");
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));

	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	login_form();
	CHECK(sends());
	login_form();
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));

	/* ocserv asks for the code under the password's name. */
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD_AND_CODE);
	login_form();
	CHECK(sends());
	new_form("passwd");
	add(TYPE_PASSWORD, "password");
	CHECK(sends() && decision.answers[0] == ANSWER_CODE);
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));

	/* An error means the password was refused: the code stays here. */
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD_AND_CODE);
	login_form();
	CHECK(sends());
	login_form();
	form.has_error = true;
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
	CHECK(!state.code_sent);
}

static void test_code_without_one(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	login_form();
	add(TYPE_PASSWORD, "secondary_password");
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
}

static void test_certificate_and_browser(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_CERTIFICATE);
	login_form();
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
	new_form("main");
	add(TYPE_HIDDEN, "token");
	CHECK(sends());

	new_form("main");
	add(TYPE_WEB, "sso-token");
	CHECK(refuses(STATUS_WEB_SIGN_IN_UNSUPPORTED));
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	CHECK(refuses(STATUS_WEB_SIGN_IN_UNSUPPORTED));
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_BROWSER);
	CHECK(sends());
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_BROWSER);
	login_form();
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
}

static void test_group(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	login_form();
	add(TYPE_GROUP, "group_list");
	form_decide(&state, &form, &decision);
	CHECK(decision.action == FORM_CHOOSE_GROUP);
	CHECK(decision.answers[0] == ANSWER_NONE && decision.answers[1] == ANSWER_NONE);
	CHECK(decision.answers[2] == ANSWER_GROUP && !state.password_sent);
	CHECK(sends());
	CHECK(decision.answers[1] == ANSWER_PASSWORD && decision.answers[2] == ANSWER_GROUP);
}

static void test_group_choice(void)
{
	static const struct group_choice CHOICES[] = {
		{ "a", "Staff" }, { "b", "Staff (remote)" }, { "staff", "Guests" }, { NULL, NULL },
	};

	CHECK(group_find(CHOICES, 4, "STAFF") == 0);
	CHECK(group_find(CHOICES, 4, "staff") == 2);
	CHECK(group_find(CHOICES, 4, "b") == 1);
	CHECK(group_find(CHOICES, 4, "B") == 4);
	CHECK(group_find(CHOICES, 4, "Staff (") == 4);
	CHECK(group_find(CHOICES, 4, "") == 4);
	CHECK(group_find(CHOICES, 1, "") == 0);
	CHECK(group_find(CHOICES, 1, "Guests") == 1);
	CHECK(group_find(CHOICES, 0, "") == 0);
}

static void test_other_protocols(void)
{
	sign_in(PROTOCOL_GLOBALPROTECT, SIGN_IN_PASSWORD_AND_CODE);
	new_form("_login");
	add(TYPE_TEXT, "user");
	add(TYPE_PASSWORD, "passwd");
	CHECK(sends() && decision.answers[1] == ANSWER_PASSWORD);
	/* A wrong password is asked for again under the same name. */
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
	new_form("_challenge");
	add(TYPE_PASSWORD, "passwd");
	CHECK(sends() && decision.answers[0] == ANSWER_CODE);
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));

	sign_in(PROTOCOL_FORTINET, SIGN_IN_PASSWORD_AND_CODE);
	new_form("_login");
	add(TYPE_TEXT, "username");
	add(TYPE_PASSWORD, "credential");
	CHECK(sends());
	new_form("_challenge");
	add(TYPE_PASSWORD, "code");
	CHECK(sends() && decision.answers[0] == ANSWER_CODE);
	sign_in(PROTOCOL_FORTINET, SIGN_IN_PASSWORD_AND_CODE);
	new_form("elsewhere");
	add(TYPE_PASSWORD, "credential");
	CHECK(refuses(STATUS_FIELD_REFUSED));
}

static void test_endless_forms(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	new_form("main");
	add(TYPE_HIDDEN, "token");
	for (unsigned at = 0; at < FORMS_MAX; at++)
		CHECK(sends());
	CHECK(refuses(STATUS_SIGN_IN_REFUSED));
}

static void test_full_form(void)
{
	sign_in(PROTOCOL_ANYCONNECT, SIGN_IN_PASSWORD);
	new_form("main");
	while (form.count < FORM_FIELDS_MAX - 1)
		add(TYPE_HIDDEN, "token");
	add(TYPE_PASSWORD, "password");
	CHECK(sends() && decision.answers[FORM_FIELDS_MAX - 1] == ANSWER_PASSWORD);
}

int main(void)
{
	test_order_does_not_matter();
	test_username_is_sent_once();
	test_unknown_fields();
	test_secrets_are_sent_once();
	test_code_without_one();
	test_certificate_and_browser();
	test_group();
	test_group_choice();
	test_other_protocols();
	test_endless_forms();
	test_full_form();
	puts("forms: ok");
	return 0;
}
