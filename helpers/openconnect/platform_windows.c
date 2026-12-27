/* Windows: a service of its own, started by the controller for each attempt
 * with the pipes' id as its one argument. */
#include "platform.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <process.h>
#include <stdio.h>
#include <string.h>

#define SERVICE_NAME "MasterVPNOpenConnect"
#define PIPE_ID_LENGTH 32

static HANDLE control_pipe = INVALID_HANDLE_VALUE;
static HANDLE packet_pipe = INVALID_HANDLE_VALUE;
/* One each, as a read and a write are under way at the same time. */
static HANDLE read_event;
static HANDLE write_event;
static SERVICE_STATUS_HANDLE service;

static void report_state(DWORD state)
{
	SERVICE_STATUS status = {
		.dwServiceType = SERVICE_WIN32_OWN_PROCESS,
		.dwCurrentState = state,
		.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0,
	};

	if (service)
		SetServiceStatus(service, &status);
}

/* Waits for an overlapped read or write that was just started. */
static bool completed(BOOL done, HANDLE pipe, OVERLAPPED *operation, DWORD *moved)
{
	if (!done && GetLastError() != ERROR_IO_PENDING)
		return false;
	return GetOverlappedResult(pipe, operation, moved, TRUE) && *moved > 0;
}

bool control_read(void *buffer, size_t size)
{
	unsigned char *at = buffer;

	while (size) {
		OVERLAPPED operation = { .hEvent = read_event };
		DWORD got = 0;

		if (!completed(ReadFile(control_pipe, at, (DWORD)size, NULL, &operation), control_pipe, &operation, &got))
			return false;
		at += got;
		size -= got;
	}
	return true;
}

bool control_write(const void *buffer, size_t size)
{
	const unsigned char *at = buffer;

	while (size) {
		OVERLAPPED operation = { .hEvent = write_event };
		DWORD put = 0;

		if (!completed(WriteFile(control_pipe, at, (DWORD)size, NULL, &operation), control_pipe, &operation, &put))
			return false;
		at += put;
		size -= put;
	}
	return true;
}

packet_handle packet_channel(void)
{
	return (packet_handle)packet_pipe;
}

/* Whether the controller's job holds this process: one process, which ends with
 * the controller. It is also what forbids a child process. */
static bool is_in_job(void)
{
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
	const DWORD needed = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
	BOOL inside = FALSE;

	return IsProcessInJob(GetCurrentProcess(), NULL, &inside) && inside &&
	       QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &limits, sizeof(limits), NULL) &&
	       (limits.BasicLimitInformation.LimitFlags & needed) == needed &&
	       limits.BasicLimitInformation.ActiveProcessLimit == 1;
}

bool platform_confine(void)
{
	PROCESS_MITIGATION_DYNAMIC_CODE_POLICY code = { 0 };
	PROCESS_MITIGATION_IMAGE_LOAD_POLICY images = { 0 };
	PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extensions = { 0 };

	code.ProhibitDynamicCode = 1;
	images.NoRemoteImages = 1;
	images.NoLowMandatoryLabelImages = 1;
	images.PreferSystem32Images = 1;
	extensions.DisableExtensionPoints = 1;
	return is_in_job() && SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &code, sizeof(code)) &&
	       SetProcessMitigationPolicy(ProcessImageLoadPolicy, &images, sizeof(images)) &&
	       SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &extensions, sizeof(extensions));
}

static unsigned __stdcall run_thread(void *watch)
{
	(*(void (**)(void))watch)();
	return 0;
}

bool platform_start_thread(void (*watch)(void))
{
	/* A function pointer cannot be passed as `void *` itself. */
	static void (*started)(void);
	uintptr_t thread;

	started = watch;
	thread = _beginthreadex(NULL, 0, run_thread, &started, 0, NULL);
	if (!thread)
		return false;
	CloseHandle((HANDLE)thread);
	return true;
}

void platform_sleep(unsigned seconds)
{
	Sleep(seconds * 1000);
}

bool platform_command(intptr_t command_socket, char command)
{
	return send((SOCKET)command_socket, &command, 1, 0) == 1;
}

bool platform_bind(int socket, bool ipv6, uint32_t interface_index)
{
	/* The IPv4 option alone takes the index in network byte order. */
	DWORD index = ipv6 ? interface_index : htonl(interface_index);

	return setsockopt((SOCKET)socket, ipv6 ? IPPROTO_IPV6 : IPPROTO_IP, ipv6 ? IPV6_UNICAST_IF : IP_UNICAST_IF,
			  (const char *)&index, sizeof(index)) == 0;
}

const char *platform_authorities(void)
{
	return NULL;
}

_Noreturn void platform_exit(void)
{
	report_state(SERVICE_STOPPED);
	/* Unlike ExitProcess(), runs nothing of the DLLs' and cannot wait for a
	 * lock that another thread holds. */
	TerminateProcess(GetCurrentProcess(), 0);
	for (;;)
		Sleep(INFINITE);
}

static DWORD WINAPI control_handler(DWORD control, DWORD event, void *data, void *context)
{
	(void)event;
	(void)data;
	(void)context;
	switch (control) {
	case SERVICE_CONTROL_STOP:
	case SERVICE_CONTROL_SHUTDOWN:
		platform_exit();
	case SERVICE_CONTROL_INTERROGATE:
		return NO_ERROR;
	default:
		return ERROR_CALL_NOT_IMPLEMENTED;
	}
}

/* The server of the pipe may not act as this account. */
static HANDLE open_pipe(const char *id, const char *kind)
{
	char name[96];
	int length = snprintf(name, sizeof(name), "\\\\.\\pipe\\MasterVPN-openconnect-%s-%s", id, kind);

	if (length < 0 || (size_t)length >= sizeof(name))
		return INVALID_HANDLE_VALUE;
	return CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
			   FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, NULL);
}

static bool open_channel(const char *id)
{
	DWORD messages = PIPE_READMODE_MESSAGE;

	if (strlen(id) != PIPE_ID_LENGTH || strspn(id, "0123456789abcdef") != PIPE_ID_LENGTH)
		return false;
	read_event = CreateEventA(NULL, TRUE, FALSE, NULL);
	write_event = CreateEventA(NULL, TRUE, FALSE, NULL);
	control_pipe = open_pipe(id, "control");
	packet_pipe = open_pipe(id, "packets");
	return read_event && write_event && control_pipe != INVALID_HANDLE_VALUE && packet_pipe != INVALID_HANDLE_VALUE &&
	       SetNamedPipeHandleState(packet_pipe, &messages, NULL, NULL);
}

static void WINAPI service_main(DWORD count, char **arguments)
{
	service = RegisterServiceCtrlHandlerExA(SERVICE_NAME, control_handler, NULL);
	if (!service)
		platform_exit();
	report_state(SERVICE_RUNNING);
	/* The first argument is the service's name. */
	if (count != 2 || !open_channel(arguments[1]))
		platform_exit();
	helper_run();
}

int main(void)
{
	static char name[] = SERVICE_NAME;
	const SERVICE_TABLE_ENTRYA table[] = { { name, service_main }, { NULL, NULL } };

	/* libopenconnect itself was loaded from beside this program; whatever is
	 * loaded from here on comes from Windows. */
	if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))
		return 1;
	SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
	return StartServiceCtrlDispatcherA(table) ? 0 : 1;
}
