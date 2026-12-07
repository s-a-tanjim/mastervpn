#pragma once
#include "adapter.h"
#include <cerrno>
#include <cstring>
#if defined(__linux__)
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
    static bool matches(const Facts &facts, const mvp_transport_target &target, uint32_t mark = 0) {
        return facts.socket && facts.unconnected && facts.unbound && facts.current_namespace
            && !facts.listening && facts.cookie && facts.inode && facts.mark == mark
            && facts.domain == (target.remote.family == 4 ? AF_INET : AF_INET6)
            && facts.type == (target.protocol == MVP_TRANSPORT_TCP ? SOCK_STREAM : SOCK_DGRAM)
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
    bool capture(int fd, mvp_transport_offer &offer) {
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
    bool approve(const mvp_transport_offer &offer, uint32_t mark) {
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
#else
class LinuxTransportSocket {
public:
    bool capture(int, mvp_transport_offer &) { return false; }
    bool approve(const mvp_transport_offer &, uint32_t) { return false; }
    void close() {}
};
#endif
