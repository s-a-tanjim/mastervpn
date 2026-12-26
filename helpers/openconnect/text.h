#ifndef MASTERVPN_OPENCONNECT_TEXT_H
#define MASTERVPN_OPENCONNECT_TEXT_H

#include <stdbool.h>
#include <stddef.h>

/* Whether the bytes are valid UTF-8 without any control character, as Rust's
 * `str::from_utf8` and `char::is_control` see them. */
bool text_is_one_line(const char *text, size_t length);

/* Equal but for the case of ASCII letters, in any locale. */
bool text_same(const char *left, const char *right);

/* Overwrites secrets in a way the compiler keeps. */
void wipe(void *memory, size_t size);

#endif
