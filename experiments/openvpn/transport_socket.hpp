#pragma once
#include "adapter.h"
#include <cerrno>
#include <cstring>
#if defined(PYXIS_OVPN_PHONE)
// First: Android also defines __linux__, and iOS __APPLE__.
#include "phone_transport_socket.hpp"
using PlatformTransportSocket = PhoneTransportSocket;
#elif defined(__linux__)
#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <openvpn/common/scoped_fd.hpp>

class LinuxTransportSocket {
    openvpn::ScopedFD fd_;
    template<class T> static bool option(int fd, int name, T &value) {
        socklen_t length = sizeof(value);
        return ::getsockopt(fd, SOL_SOCKET, name, &value, &length) == 0 && length == sizeof(value);
    }
public:
    struct Facts {
        int domain = 0, type = 0, protocol = 0, listening = 0;
        uint32_t mark = 0;
        uint64_t cookie = 0, device = 0, inode = 0;
        bool socket = false, unconnected = false, unbound = false, current_namespace = false;
    };
    static bool matches(const Facts &facts, const pyxis_transport_target &target, uint32_t mark = 0) {
        return facts.socket && facts.unconnected && facts.unbound && facts.current_namespace
            && !facts.listening && facts.cookie && facts.inode && facts.mark == mark
            && facts.domain == (target.remote.family == 4 ? AF_INET : AF_INET6)
            && facts.type == (target.protocol == PYXIS_TRANSPORT_TCP ? SOCK_STREAM : SOCK_DGRAM)
            && facts.protocol == static_cast<int>(target.protocol);
    }
    static bool inspect(int fd, Facts &out) {
        out = {};
        struct stat file{};
        if (::fstat(fd, &file) < 0 || !S_ISSOCK(file.st_mode)) return false;
        out.socket = true;
        if (!option(fd, SO_DOMAIN, out.domain) || !option(fd, SO_TYPE, out.type)
            || !option(fd, SO_PROTOCOL, out.protocol) || !option(fd, SO_ACCEPTCONN, out.listening)
            || !option(fd, SO_MARK, out.mark) || !option(fd, SO_COOKIE, out.cookie)) return false;
        sockaddr_storage peer{};
        socklen_t length = sizeof(peer);
        out.unconnected = ::getpeername(fd, reinterpret_cast<sockaddr *>(&peer), &length) < 0 && errno == ENOTCONN;
        sockaddr_storage local{};
        length = sizeof(local);
        if (::getsockname(fd, reinterpret_cast<sockaddr *>(&local), &length) < 0) return false;
        if (local.ss_family == AF_INET && length == sizeof(sockaddr_in)) {
            sockaddr_in address{}; std::memcpy(&address, &local, sizeof(address));
            out.unbound = !address.sin_port && address.sin_addr.s_addr == INADDR_ANY;
        } else if (local.ss_family == AF_INET6 && length == sizeof(sockaddr_in6)) {
            sockaddr_in6 address{}; std::memcpy(&address, &local, sizeof(address));
            out.unbound = !address.sin6_port && !address.sin6_scope_id && !address.sin6_flowinfo
                && IN6_IS_ADDR_UNSPECIFIED(&address.sin6_addr);
        }
        openvpn::ScopedFD socket_ns(::ioctl(fd, SIOCGSKNS));
        openvpn::ScopedFD current_ns(::open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC));
        struct stat socket_info{}, current_info{};
        if (!socket_ns.defined() || !current_ns.defined()
            || ::fstat(socket_ns(), &socket_info) < 0 || ::fstat(current_ns(), &current_info) < 0) return false;
        out.device = socket_info.st_dev; out.inode = socket_info.st_ino;
        out.current_namespace = socket_info.st_dev == current_info.st_dev && socket_info.st_ino == current_info.st_ino;
        return true;
    }
    bool capture(int fd, pyxis_transport_offer &offer) {
        int duplicate;
        do { duplicate = ::fcntl(fd, F_DUPFD_CLOEXEC, 0); } while (duplicate < 0 && errno == EINTR);
        if (duplicate < 0) return false;
        fd_.reset(duplicate);
        Facts facts;
        if (!inspect(fd_(), facts) || !matches(facts, offer.target)) { close(); return false; }
        offer.socket_cookie = facts.cookie;
        offer.namespace_device = facts.device; offer.namespace_inode = facts.inode;
        return true;
    }
    bool approve(const pyxis_transport_offer &offer, uint32_t mark) {
        Facts facts;
        if (!mark || !inspect(fd_(), facts) || !matches(facts, offer.target)
            || facts.cookie != offer.socket_cookie || facts.device != offer.namespace_device
            || facts.inode != offer.namespace_inode) return false;
        if (::setsockopt(fd_(), SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0) return false;
        return inspect(fd_(), facts) && matches(facts, offer.target, mark)
            && facts.cookie == offer.socket_cookie && facts.device == offer.namespace_device
            && facts.inode == offer.namespace_inode;
    }
    void close() { fd_.reset(); }
};
using PlatformTransportSocket = LinuxTransportSocket;
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>

// UNVERIFIED on Windows: built by CI, not yet run against a server.
// Core's thread is blocked in socket_protect while the host reviews, so the raw
// SOCKET stays valid without a duplicate. This class never closes it.
class WindowsTransportSocket {
    SOCKET socket_ = INVALID_SOCKET;
    struct Facts {
        int family = 0, type = 0, protocol = 0;
        BOOL listening = FALSE;
        DWORD interface_index = 0;
        bool unconnected = false, unbound = false;
    };
    static bool inspect(SOCKET socket, int family, Facts &out) {
        out = {};
        WSAPROTOCOL_INFOW info{};
        int length = sizeof(info);
        if (::getsockopt(socket, SOL_SOCKET, SO_PROTOCOL_INFOW, reinterpret_cast<char *>(&info), &length) != 0
            || length != sizeof(info)) return false;
        out.family = info.iAddressFamily; out.type = info.iSocketType; out.protocol = info.iProtocol;
        length = sizeof(out.listening);
        if (::getsockopt(socket, SOL_SOCKET, SO_ACCEPTCONN, reinterpret_cast<char *>(&out.listening), &length) != 0
            && ::WSAGetLastError() != WSAENOPROTOOPT) return false; // UDP sockets have no listen state.
        sockaddr_storage address{};
        length = sizeof(address);
        out.unconnected = ::getpeername(socket, reinterpret_cast<sockaddr *>(&address), &length) != 0
            && ::WSAGetLastError() == WSAENOTCONN;
        length = sizeof(address);
        // An unbound Windows socket has no name: getsockname fails with WSAEINVAL.
        out.unbound = ::getsockname(socket, reinterpret_cast<sockaddr *>(&address), &length) != 0
            && ::WSAGetLastError() == WSAEINVAL;
        DWORD value = 0;
        length = sizeof(value);
        const int level = family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
        const int name = family == AF_INET ? IP_UNICAST_IF : IPV6_UNICAST_IF;
        if (::getsockopt(socket, level, name, reinterpret_cast<char *>(&value), &length) != 0
            || length != sizeof(value)) return false;
        // IPv4 sets the index in network byte order, but getsockopt returns it in
        // host order (observed on Windows 11); IPv6 uses host order both ways.
        out.interface_index = value;
        return true;
    }
    static bool matches(const Facts &facts, const pyxis_transport_target &target, DWORD index = 0) {
        return facts.unconnected && facts.unbound && !facts.listening && facts.interface_index == index
            && facts.family == (target.remote.family == 4 ? AF_INET : AF_INET6)
            && facts.type == (target.protocol == PYXIS_TRANSPORT_TCP ? SOCK_STREAM : SOCK_DGRAM)
            && facts.protocol == static_cast<int>(target.protocol);
    }
public:
    bool capture(SOCKET socket, pyxis_transport_offer &offer) {
        socket_ = socket;
        Facts facts;
        const int family = offer.target.remote.family == 4 ? AF_INET : AF_INET6;
        if (socket == INVALID_SOCKET || !inspect(socket, family, facts) || !matches(facts, offer.target)) {
            close(); return false;
        }
        return true;
    }
    // `index` is the physical interface the host chose; zero is refused.
    bool approve(const pyxis_transport_offer &offer, uint32_t index) {
        if (!index || socket_ == INVALID_SOCKET) return false;
        const int family = offer.target.remote.family == 4 ? AF_INET : AF_INET6;
        Facts facts;
        if (!inspect(socket_, family, facts) || !matches(facts, offer.target)) return false;
        const DWORD value = family == AF_INET ? htonl(index) : index;
        if (::setsockopt(socket_, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
                family == AF_INET ? IP_UNICAST_IF : IPV6_UNICAST_IF,
                reinterpret_cast<const char *>(&value), sizeof(value)) != 0) return false;
        return inspect(socket_, family, facts) && matches(facts, offer.target, index);
    }
    void close() { socket_ = INVALID_SOCKET; }
};
using PlatformTransportSocket = WindowsTransportSocket;
#elif defined(__APPLE__)
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <openvpn/common/scoped_fd.hpp>

// Run by CI on a hosted Mac, not yet on a user's. As on Windows, the host binds the socket to the
// physical interface it chose (IP_BOUND_IF / IPV6_BOUND_IF), so the transport
// never enters the utun. Darwin has no SO_DOMAIN or SO_PROTOCOL: the family
// comes from getsockname and the protocol from the socket type.
class DarwinTransportSocket {
    openvpn::ScopedFD fd_;
    struct Facts {
        int family = 0, type = 0, listening = 0;
        unsigned int interface_index = 0;
        bool socket = false, unconnected = false, unbound = false;
    };
    template<class T> static bool option(int fd, int level, int name, T &value) {
        socklen_t length = sizeof(value);
        return ::getsockopt(fd, level, name, &value, &length) == 0 && length == sizeof(value);
    }
    static bool inspect(int fd, Facts &out) {
        out = {};
        struct stat file{};
        if (::fstat(fd, &file) < 0 || !S_ISSOCK(file.st_mode)) return false;
        out.socket = true;
        if (!option(fd, SOL_SOCKET, SO_TYPE, out.type)) return false;
        // Darwin may not answer SO_ACCEPTCONN; a listening socket is bound to
        // a port, which the unbound check below refuses anyway.
        if (!option(fd, SOL_SOCKET, SO_ACCEPTCONN, out.listening)) {
            if (errno != ENOPROTOOPT) return false;
            out.listening = 0;
        }
        sockaddr_storage peer{};
        socklen_t length = sizeof(peer);
        out.unconnected = ::getpeername(fd, reinterpret_cast<sockaddr *>(&peer), &length) < 0 && errno == ENOTCONN;
        sockaddr_storage local{};
        length = sizeof(local);
        if (::getsockname(fd, reinterpret_cast<sockaddr *>(&local), &length) < 0) return false;
        out.family = local.ss_family;
        if (local.ss_family == AF_INET && length >= sizeof(sockaddr_in)) {
            sockaddr_in address{}; std::memcpy(&address, &local, sizeof(address));
            out.unbound = !address.sin_port && address.sin_addr.s_addr == INADDR_ANY;
            return option(fd, IPPROTO_IP, IP_BOUND_IF, out.interface_index);
        }
        if (local.ss_family == AF_INET6 && length >= sizeof(sockaddr_in6)) {
            sockaddr_in6 address{}; std::memcpy(&address, &local, sizeof(address));
            out.unbound = !address.sin6_port && !address.sin6_scope_id && !address.sin6_flowinfo
                && IN6_IS_ADDR_UNSPECIFIED(&address.sin6_addr);
            return option(fd, IPPROTO_IPV6, IPV6_BOUND_IF, out.interface_index);
        }
        return false;
    }
    static bool matches(const Facts &facts, const pyxis_transport_target &target, unsigned int index = 0) {
        const bool tcp = target.protocol == PYXIS_TRANSPORT_TCP;
        return facts.socket && facts.unconnected && facts.unbound && !facts.listening
            && facts.interface_index == index
            && (tcp || target.protocol == PYXIS_TRANSPORT_UDP)
            && facts.family == (target.remote.family == 4 ? AF_INET : AF_INET6)
            && facts.type == (tcp ? SOCK_STREAM : SOCK_DGRAM);
    }
public:
    bool capture(int fd, pyxis_transport_offer &offer) {
        int duplicate;
        do { duplicate = ::fcntl(fd, F_DUPFD_CLOEXEC, 0); } while (duplicate < 0 && errno == EINTR);
        if (duplicate < 0) return false;
        fd_.reset(duplicate);
        Facts facts;
        if (!inspect(fd_(), facts) || !matches(facts, offer.target)) { close(); return false; }
        return true;
    }
    // `index` is the physical interface the host chose; zero is refused.
    bool approve(const pyxis_transport_offer &offer, uint32_t index) {
        Facts facts;
        if (!index || !fd_.defined() || !inspect(fd_(), facts) || !matches(facts, offer.target)) return false;
        const unsigned int value = index;
        const bool ipv4 = facts.family == AF_INET;
        if (::setsockopt(fd_(), ipv4 ? IPPROTO_IP : IPPROTO_IPV6, ipv4 ? IP_BOUND_IF : IPV6_BOUND_IF,
                &value, sizeof(value)) < 0) return false;
        return inspect(fd_(), facts) && matches(facts, offer.target, index);
    }
    void close() { fd_.reset(); }
};
using PlatformTransportSocket = DarwinTransportSocket;
#else
class UnsupportedTransportSocket {
public:
    bool capture(int, pyxis_transport_offer &) { return false; }
    bool approve(const pyxis_transport_offer &, uint32_t) { return false; }
    void close() {}
};
using PlatformTransportSocket = UnsupportedTransportSocket;
#endif
