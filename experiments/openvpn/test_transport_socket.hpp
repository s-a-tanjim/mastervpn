#pragma once
#ifndef PYXIS_OVPN_TEST_TRANSPORT
#error "Synthetic socket approval must never enter the ordinary library."
#endif
#include "transport_socket.hpp"
// Explicitly enabled, handle-local fixture. Real sockets use the ordinary path.
// The pipe stays unconnected and performs no I/O; no VPN success is simulated.
class FixtureTransportSocket : public PlatformTransportSocket {
    bool fixture_ = false;
    openvpn::ScopedFD pipe_;
public:
    void enable_pipe() { fixture_ = true; }
    bool capture(int fd, pyxis_transport_offer &offer) {
        if (!fixture_) return PlatformTransportSocket::capture(fd, offer);
        pipe_.reset(::fcntl(fd, F_DUPFD_CLOEXEC, 0));
        struct stat info{};
        if (!pipe_.defined() || ::fstat(pipe_(), &info) < 0 || !S_ISFIFO(info.st_mode)) return false;
        offer.socket_cookie = 5; offer.namespace_device = 6; offer.namespace_inode = 7;
        return true;
    }
    bool approve(const pyxis_transport_offer &offer, uint32_t mark) {
        if (!fixture_) return PlatformTransportSocket::approve(offer, mark);
        return pipe_.defined() && mark && offer.socket_cookie == 5
            && offer.namespace_device == 6 && offer.namespace_inode == 7;
    }
    void close() { pipe_.reset(); PlatformTransportSocket::close(); }
};
