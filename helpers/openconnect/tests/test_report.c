#include "report.h"
#include "test.h"
#include "text.h"

#include <string.h>

static struct report report;

static bool reads(const char *expected)
{
	return !report.failed && report.length == strlen(expected) &&
	       memcmp(report.text, expected, report.length) == 0;
}

static void test_sign_in(void)
{
	char url[URL_MAX_BYTES + 2];

	CHECK(report_sign_in(&report, "https://vpn.example.com/sso?a=b"));
	CHECK(reads("sign-in\nhttps://vpn.example.com/sso?a=b\n"));
	CHECK(!report_sign_in(&report, ""));
	CHECK(!report_sign_in(&report, "https://vpn.example.com/\ntunnel"));
	CHECK(!report_sign_in(&report, "https://vpn.example.com/\xC2\x9B"));
	CHECK(!report_sign_in(&report, "https://vpn.example.com/\xFF"));
	memset(url, 'a', sizeof(url));
	url[URL_MAX_BYTES + 1] = '\0';
	CHECK(!report_sign_in(&report, url));
	url[URL_MAX_BYTES] = '\0';
	CHECK(report_sign_in(&report, url));
}

static void test_tunnel(void)
{
	report_tunnel(&report);
	report_value(&report, "INTERNAL_IP4_ADDRESS", "192.0.2.10");
	report_value(&report, "CISCO_DEF_DOMAIN", NULL);
	report_value(&report, "CISCO_DEF_DOMAIN", "");
	report_number(&report, "INTERNAL_IP4_MTU", 1400);
	report_open(&report, "INTERNAL_IP4_DNS");
	report_part(&report, "192.0.2.53", 10);
	report_part(&report, " ", 1);
	report_part(&report, "192.0.2.54", 10);
	report_close(&report);
	CHECK(reads("tunnel\nINTERNAL_IP4_ADDRESS=192.0.2.10\nINTERNAL_IP4_MTU=1400\n"
		    "INTERNAL_IP4_DNS=192.0.2.53 192.0.2.54\n"));

	/* A server cannot add a line of its own. */
	report_tunnel(&report);
	report_value(&report, "CISCO_DEF_DOMAIN", "example.com\nINTERNAL_IP4_ADDRESS=192.0.2.66");
	CHECK(report.failed);
}

static void test_too_long(void)
{
	static char value[REPORT_MAX];

	memset(value, 'a', sizeof(value));
	/* "tunnel\nX=" and the last line's end. */
	value[REPORT_MAX - 10] = '\0';
	report_tunnel(&report);
	report_value(&report, "X", value);
	CHECK(!report.failed && report.length == REPORT_MAX);
	report_close(&report);
	CHECK(report.failed && report.length == REPORT_MAX);
}

static void test_routes(void)
{
	static const char *const IPV4[] = {
		"192.0.2.0/255.255.255.0", "192.0.2.0/24", "192.0.2.1", "0.0.0.0/0", "0.0.0.0/0.0.0.0",
		"192.0.2.1/255.255.255.255",
	};
	static const char *const NEITHER[] = {
		"", "/", "192.0.2/24", "192.0.2.0/33", "192.0.2.0/255.0.255.0", "192.0.2.0/", "192.0.2.256/24",
		"192.0.2.0.1/24", "2001:db8::/129", "2001:db8::/", "example.com", "192.0.2.0/4294967320",
	};
	struct route_counts counts = { 0, 0 };

	for (size_t at = 0; at < sizeof(IPV4) / sizeof(IPV4[0]); at++) {
		route_count(&counts, IPV4[at]);
		CHECK(counts.ipv4 == at + 1 && counts.ipv6 == 0);
	}
	counts = (struct route_counts){ 0, 0 };
	for (size_t at = 0; at < sizeof(NEITHER) / sizeof(NEITHER[0]); at++) {
		route_count(&counts, NEITHER[at]);
		CHECK(counts.ipv4 == 0 && counts.ipv6 == 0);
	}
	route_count(&counts, "2001:db8::/32");
	route_count(&counts, "2001:db8::1");
	CHECK(counts.ipv4 == 0 && counts.ipv6 == 2);
}

static void test_banner(void)
{
	CHECK(banner_length("") == 0);
	CHECK(banner_length("Hello%20there%0A") == 12);
	CHECK(banner_length("100%") == 4);
	CHECK(banner_length("%2") == 2);
	CHECK(banner_length("%zz") == 3);
}

static void test_text(void)
{
	CHECK(text_is_one_line("", 0));
	CHECK(!text_is_one_line("a\0b", 3));
	CHECK(!text_is_one_line("\x7F", 1));
	CHECK(text_is_one_line("\xC2\xA0", 2));
	CHECK(!text_is_one_line("\xC2", 1));
	CHECK(!text_is_one_line("\xE0\x80\x80", 3));
	CHECK(!text_is_one_line("\xF4\x90\x80\x80", 4));
	CHECK(!text_is_one_line("\xF8\x88\x80\x80\x80", 5));
	CHECK(text_same("VPN.example.com", "vpn.EXAMPLE.com"));
	CHECK(!text_same("vpn.example.com", "vpn.example.com."));
	CHECK(!text_same("vpn", "vpn.example.com"));
}

int main(void)
{
	test_sign_in();
	test_tunnel();
	test_too_long();
	test_routes();
	test_banner();
	test_text();
	puts("report: ok");
	return 0;
}
