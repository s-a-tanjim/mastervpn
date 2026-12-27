/* The START parser under libFuzzer (`make fuzz`). With REPLAY it has a main()
 * that changes single bytes of one valid message, so that compilers without
 * libFuzzer exercise the same entry. */
#include "channel.h"
#include "text.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct start start;
	enum status refusal;

	/* What the rest of the helper relies on. */
	if (start_read(data, size, &start, &refusal) &&
	    (!start.host[0] || !text_is_one_line(start.host, strlen(start.host)) || start.port == 0 ||
	     start.port > 65535 || (start.address_size != 4 && start.address_size != 16) ||
	     start.mtu < MTU_MIN || start.mtu > MTU_MAX || start.interface_index == 0))
		abort();
	return 0;
}

#ifdef REPLAY
#include <stdio.h>

int main(void)
{
	static const char MESSAGE[] =
		"MVOC\0\1\0\12"
		"\0\1\0\0\0\0\0\1\1"
		"\0\2\0\0\0\0\0\13example.com"
		"\0\3\0\0\0\0\0\2\1\273"
		"\0\5\0\0\0\0\0\4\300\0\2\1"
		"\0\6\0\0\0\0\0\4\0\0\0\7"
		"\0\7\0\0\0\0\0\2\5\170"
		"\0\10\0\0\0\0\0\1\1"
		"\0\12\0\0\0\0\0\5alice"
		"\0\13\0\0\0\0\0\6secret"
		"\0\15\0\0\0\0\0\1\1";
	const size_t size = sizeof(MESSAGE) - 1;
	static struct start start;
	enum status refusal;
	uint8_t *copy = malloc(size);

	if (!copy || !start_read((const uint8_t *)MESSAGE, size, &start, &refusal))
		return 1;
	for (size_t at = 0; at < size; at++) {
		for (unsigned value = 0; value < 256; value++) {
			memcpy(copy, MESSAGE, size);
			copy[at] = (uint8_t)value;
			LLVMFuzzerTestOneInput(copy, size);
		}
	}
	free(copy);
	puts("start replay: ok");
	return 0;
}
#endif
