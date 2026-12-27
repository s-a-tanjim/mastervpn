#include "text.h"

#include <stdint.h>

bool text_is_one_line(const char *text, size_t length)
{
	const unsigned char *bytes = (const unsigned char *)text;
	size_t at = 0;

	while (at < length) {
		uint32_t character = bytes[at];
		uint32_t smallest;
		size_t more;

		if (character < 0x80) {
			more = 0;
			smallest = 0;
		} else if ((character & 0xE0) == 0xC0) {
			character &= 0x1F;
			more = 1;
			smallest = 0x80;
		} else if ((character & 0xF0) == 0xE0) {
			character &= 0x0F;
			more = 2;
			smallest = 0x800;
		} else if ((character & 0xF8) == 0xF0) {
			character &= 0x07;
			more = 3;
			smallest = 0x10000;
		} else {
			return false;
		}
		if (more >= length - at)
			return false;
		for (size_t next = 1; next <= more; next++) {
			if ((bytes[at + next] & 0xC0) != 0x80)
				return false;
			character = character << 6 | (bytes[at + next] & 0x3Fu);
		}
		if (character < smallest || character > 0x10FFFF ||
		    (character >= 0xD800 && character <= 0xDFFF))
			return false;
		if (character < 0x20 || (character >= 0x7F && character <= 0x9F))
			return false;
		at += more + 1;
	}
	return true;
}

static char lower(char character)
{
	return character >= 'A' && character <= 'Z' ? (char)(character - 'A' + 'a') : character;
}

bool text_same(const char *left, const char *right)
{
	while (*left && lower(*left) == lower(*right)) {
		left++;
		right++;
	}
	return lower(*left) == lower(*right);
}

void wipe(void *memory, size_t size)
{
	volatile unsigned char *bytes = memory;

	while (size--)
		*bytes++ = 0;
}
