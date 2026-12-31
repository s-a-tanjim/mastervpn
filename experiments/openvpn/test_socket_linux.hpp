#pragma once
#include <sched.h>

// Called only by the opt-in, isolated lab. No socket connects or sends packets.
static void check_linux_sockets() {
    CHECK(tun_lab::isolated());
    for (bool ipv6 : {false, true}) {
        for (bool tcp : {false, true}) {
            const int family = ipv6 ? AF_INET6 : AF_INET;
            const int type = tcp ? SOCK_STREAM : SOCK_DGRAM;
            const std::string remote = ipv6 ? "2001:db8::1" : "198.51.100.1";
            pyxis_transport_target target{};
            target.remote.family = ipv6 ? 6 : 4; target.port = 1194;
            target.protocol = tcp ? PYXIS_TRANSPORT_TCP : PYXIS_TRANSPORT_UDP;
            openvpn::IP::Addr::from_string(remote).to_byte_string_variable(target.remote.bytes);
            openvpn::ScopedFD fd(::socket(family, type | SOCK_CLOEXEC, target.protocol));
            CHECK(fd.defined());
            LinuxTransportSocket::Facts facts;
            CHECK(LinuxTransportSocket::inspect(fd(), facts) && LinuxTransportSocket::matches(facts, target));
            TransportGate<> gate;
            bool allowed = false;
            std::thread worker([&] { allowed = gate.protect(fd(), target, remote, ipv6); });
            const auto offer = socket_review(gate);
            CHECK(offer.socket_cookie == facts.cookie && offer.namespace_device == facts.device && offer.namespace_inode == facts.inode);
            CHECK(gate.approve(offer.generation, 42) == PYXIS_OK);
            worker.join();
            CHECK(allowed && gate.read().state == PYXIS_TRANSPORT_RELEASED);
            CHECK(LinuxTransportSocket::inspect(fd(), facts) && LinuxTransportSocket::matches(facts, target, 42));
            CHECK(::fcntl(fd(), F_GETFD) >= 0); // Core/host retains the original.
            CHECK(!gate.protect(fd(), target, remote, ipv6)); // Never adopt a premarked socket.
            CHECK(gate.read().error == PYXIS_TRANSPORT_BAD_SOCKET);

            fd.reset(::socket(family, type | SOCK_CLOEXEC, target.protocol));
            CHECK(fd.defined());
            TransportGate<> changed;
            worker = std::thread([&] { allowed = changed.protect(fd(), target, remote, ipv6); });
            const auto pending = socket_review(changed);
            uint32_t foreign = 99;
            CHECK(::setsockopt(fd(), SOL_SOCKET, SO_MARK, &foreign, sizeof(foreign)) == 0);
            CHECK(changed.approve(pending.generation, 42) == PYXIS_UNSUPPORTED);
            worker.join(); CHECK(!allowed);
            CHECK(LinuxTransportSocket::inspect(fd(), facts) && facts.mark == 99);

            fd.reset(::socket(family, type | SOCK_CLOEXEC, target.protocol));
            CHECK(fd.defined());
            TransportGate<> wrong_namespace;
            worker = std::thread([&] { allowed = wrong_namespace.protect(fd(), target, remote, ipv6); });
            const auto isolated_offer = socket_review(wrong_namespace);
            std::thread outsider([&] {
                CHECK(::unshare(CLONE_NEWNET) == 0);
                CHECK(wrong_namespace.approve(isolated_offer.generation, 42) == PYXIS_UNSUPPORTED);
            });
            outsider.join(); worker.join(); CHECK(!allowed);
            CHECK(LinuxTransportSocket::inspect(fd(), facts) && facts.mark == 0);

            // A different cookie cannot authorize this socket, even in its namespace.
            LinuxTransportSocket direct;
            pyxis_transport_offer captured{}; captured.target = target;
            CHECK(direct.capture(fd(), captured));
            captured.socket_cookie += 1;
            CHECK(!direct.approve(captured, 42));
            direct.close();
            CHECK(LinuxTransportSocket::inspect(fd(), facts) && facts.mark == 0);

            if (ipv6) {
                sockaddr_in6 local{}; local.sin6_family = AF_INET6;
                CHECK(::bind(fd(), reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
            } else {
                sockaddr_in local{}; local.sin_family = AF_INET;
                CHECK(::bind(fd(), reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
            }
            TransportGate<> bound;
            CHECK(!bound.protect(fd(), target, remote, ipv6));
        }
    }
    std::puts("Linux socket lab passed: TCP/UDP IPv4/IPv6 inspection, mark readback, changed-state refusal, namespace binding, and retained originals; no transport packets sent.");
}
