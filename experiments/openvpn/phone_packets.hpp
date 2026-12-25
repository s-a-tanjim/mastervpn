#pragma once
#include <sys/socket.h>
#include <sys/stat.h>

// What an app lends in place of a TUN: its end of a socket pair that carries one
// IP packet per datagram. The app moves the packets between the other end and the
// system's VPN, so Core never holds the VPN itself.
inline bool phone_packet_socket(int fd) {
    struct stat file{};
    int type = 0;
    socklen_t length = sizeof(type);
    if (::fstat(fd, &file) < 0 || !S_ISSOCK(file.st_mode)
        || ::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) < 0 || type != SOCK_DGRAM) return false;
    sockaddr_storage address{};
    length = sizeof(address);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&address), &length) < 0 || address.ss_family != AF_UNIX) return false;
    length = sizeof(address);
    return ::getpeername(fd, reinterpret_cast<sockaddr *>(&address), &length) == 0;
}
