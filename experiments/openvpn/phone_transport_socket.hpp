#pragma once
#include "adapter.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <openvpn/common/scoped_fd.hpp>

// An app has no mark or interface of its own to give a socket. The system keeps
// it out of the VPN instead: on Android when the host asks with a duplicate
// (VpnService.protect), on iOS by itself for every socket of the extension.
class PhoneTransportSocket {
    openvpn::ScopedFD fd_;
    bool lent_ = false;
    template<class T> static bool option(int fd, int name, T &value) {
        socklen_t length = sizeof(value);
        return ::getsockopt(fd, SOL_SOCKET, name, &value, &length) == 0 && length == sizeof(value);
    }
    static int duplicate(int fd) {
        int copy;
        do { copy = ::fcntl(fd, F_DUPFD_CLOEXEC, 0); } while (copy < 0 && errno == EINTR);
        return copy;
    }
    static bool unbound(const sockaddr_storage &local) {
        if (local.ss_family == AF_INET) {
            sockaddr_in address{}; std::memcpy(&address, &local, sizeof(address));
            return !address.sin_port && address.sin_addr.s_addr == INADDR_ANY;
        }
        sockaddr_in6 address{}; std::memcpy(&address, &local, sizeof(address));
        return !address.sin6_port && !address.sin6_scope_id && IN6_IS_ADDR_UNSPECIFIED(&address.sin6_addr);
    }
    // The kind of socket the target needs, not connected and not bound, so
    // nothing was sent from it yet. Darwin has no SO_DOMAIN or SO_PROTOCOL.
    static bool matches(int fd, const pyxis_transport_target &target) {
        const bool tcp = target.protocol == PYXIS_TRANSPORT_TCP;
        const int family = target.remote.family == 4 ? AF_INET : AF_INET6;
        struct stat file{};
        int type = 0;
        if (::fstat(fd, &file) < 0 || !S_ISSOCK(file.st_mode) || !option(fd, SO_TYPE, type)
            || type != (tcp ? SOCK_STREAM : SOCK_DGRAM)) return false;
        sockaddr_storage address{};
        socklen_t length = sizeof(address);
        if (::getpeername(fd, reinterpret_cast<sockaddr *>(&address), &length) == 0 || errno != ENOTCONN) return false;
        address = {};
        length = sizeof(address);
        return ::getsockname(fd, reinterpret_cast<sockaddr *>(&address), &length) == 0
            && address.ss_family == family && unbound(address);
    }
public:
    // What the gate's approval says in place of a mark or an interface index.
    static constexpr uint32_t protected_by_host = 1;
    bool capture(int fd, pyxis_transport_offer &offer) {
        fd_.reset(duplicate(fd));
        lent_ = false;
        if (fd_.defined() && matches(fd_(), offer.target)) return true;
        close();
        return false;
    }
    int lend() {
        const int copy = duplicate(fd_());
        if (copy >= 0) lent_ = true;
        return copy;
    }
    // A host that never took the socket cannot have protected it.
    bool approve(const pyxis_transport_offer &offer, uint32_t approval) {
        return approval == protected_by_host && lent_ && matches(fd_(), offer.target);
    }
    void close() { fd_.reset(); lent_ = false; }
};
