#pragma once
// The phones' socket and packet approvals, on the Linux host's own sockets. No
// socket sends anything; the packets stay inside a socket pair. Include after
// test_tun_fd.hpp and test_socket_gate.hpp.
#include <array>
#include <sys/un.h>

static openvpn::ScopedFD new_socket(int family, int type) {
    openvpn::ScopedFD fd(::socket(family, type | SOCK_CLOEXEC, 0));
    CHECK(fd.defined());
    return fd;
}
static bool same_file(int left, int right) {
    struct stat a{}, b{};
    CHECK(::fstat(left, &a) == 0 && ::fstat(right, &b) == 0);
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

// One socket offered to the host by Core's callback, on its own thread.
struct OfferedSocket {
    pyxis_ovpn client;
    openvpn::ScopedFD fd;
    bool released = false;
    std::thread engine;
    uint64_t generation = 0;
    OfferedSocket(openvpn::ScopedFD socket, const pyxis_transport_target &target) : fd(std::move(socket)) {
        const bool ipv6 = target.remote.family == 6;
        engine = std::thread([this, target, ipv6] {
            released = client.transport.protect(fd(), target, ipv6 ? "2001:db8::1" : "198.51.100.1", ipv6);
        });
    }
    void review() {
        const auto offer = socket_review(client.transport);
        CHECK(!offer.mark && !offer.socket_cookie && !offer.namespace_device && !offer.namespace_inode);
        generation = offer.generation;
    }
    openvpn::ScopedFD lend() {
        int32_t lent = -1;
        CHECK(pyxis_ovpn_transport_lend(&client, generation, &lent) == PYXIS_OK && lent >= 0);
        return openvpn::ScopedFD(lent);
    }
    bool finish(uint32_t state) {
        engine.join();
        CHECK(client.transport.read().state == state);
        CHECK(::fcntl(fd(), F_GETFD) >= 0); // Core's own socket is never closed here.
        return released;
    }
};

static void check_phone_sockets() {
    static_assert(review_limit == std::chrono::seconds(25));
    for (const bool ipv6 : {false, true}) {
        for (const bool tcp : {false, true}) {
            pyxis_transport_target target{};
            target.remote.family = ipv6 ? 6 : 4; target.port = 1194;
            target.protocol = tcp ? PYXIS_TRANSPORT_TCP : PYXIS_TRANSPORT_UDP;
            openvpn::IP::Addr::from_string(ipv6 ? "2001:db8::1" : "198.51.100.1").to_byte_string_variable(target.remote.bytes);
            const int family = ipv6 ? AF_INET6 : AF_INET, type = tcp ? SOCK_STREAM : SOCK_DGRAM;

            OfferedSocket good(new_socket(family, type), target);
            good.review();
            int32_t stale = 0;
            CHECK(pyxis_ovpn_transport_lend(&good.client, good.generation + 1, &stale) == PYXIS_INVALID_STATE && stale == -1);
            {
                const auto lent = good.lend();
                CHECK(lent() != good.fd() && same_file(lent(), good.fd()));
                CHECK(::fcntl(lent(), F_GETFD) & FD_CLOEXEC);
                CHECK(same_file(good.lend()(), good.fd())); // The host may ask again.
            }
            CHECK(pyxis_ovpn_transport_approve(&good.client, good.generation, 42) == PYXIS_UNSUPPORTED);
            CHECK(pyxis_ovpn_transport_approve_protected(&good.client, good.generation + 1) == PYXIS_INVALID_STATE);
            CHECK(pyxis_ovpn_transport_approve_protected(&good.client, good.generation) == PYXIS_OK);
            CHECK(good.finish(PYXIS_TRANSPORT_RELEASED));
            CHECK(pyxis_ovpn_transport_lend(&good.client, good.generation, &stale) == PYXIS_INVALID_STATE && stale == -1);
            CHECK(pyxis_ovpn_transport_approve_protected(&good.client, good.generation) == PYXIS_INVALID_STATE);

            OfferedSocket never_lent(new_socket(family, type), target);
            never_lent.review();
            CHECK(pyxis_ovpn_transport_approve_protected(&never_lent.client, never_lent.generation) == PYXIS_UNSUPPORTED);
            CHECK(!never_lent.finish(PYXIS_TRANSPORT_INVALID));

            for (auto &[other_family, other_type] : {std::pair{ipv6 ? AF_INET : AF_INET6, type},
                {family, tcp ? SOCK_DGRAM : SOCK_STREAM}, {AF_UNIX, type}}) {
                OfferedSocket wrong(new_socket(other_family, other_type), target);
                CHECK(!wrong.finish(PYXIS_TRANSPORT_INVALID));
                CHECK(wrong.client.transport.read().error == PYXIS_TRANSPORT_BAD_SOCKET);
            }
        }
    }
    const pyxis_transport_target target{{4, {198, 51, 100, 1}}, 1194, PYXIS_TRANSPORT_UDP};
    sockaddr_in loopback{};
    loopback.sin_family = AF_INET; loopback.sin_port = htons(9); loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto connect = [&](int fd) { CHECK(::connect(fd, reinterpret_cast<sockaddr *>(&loopback), sizeof(loopback)) == 0); };
    auto connected = new_socket(AF_INET, SOCK_DGRAM);
    connect(connected());
    OfferedSocket refused(std::move(connected), target);
    CHECK(!refused.finish(PYXIS_TRANSPORT_INVALID));
    // Connected or bound through the lent duplicate, after the first look.
    for (const bool bind : {false, true}) {
        OfferedSocket changed(new_socket(AF_INET, SOCK_DGRAM), target);
        changed.review();
        const auto lent = changed.lend();
        loopback.sin_port = 0;
        if (bind) CHECK(::bind(lent(), reinterpret_cast<sockaddr *>(&loopback), sizeof(loopback)) == 0);
        loopback.sin_port = htons(9);
        if (!bind) connect(lent());
        CHECK(pyxis_ovpn_transport_approve_protected(&changed.client, changed.generation) == PYXIS_UNSUPPORTED);
        CHECK(!changed.finish(PYXIS_TRANSPORT_INVALID));
    }
    std::puts("Phone sockets: lent duplicates, stale and unlent refusals, and changed-state refusals passed.");
}

struct PacketPair {
    openvpn::ScopedFD core, host;
    explicit PacketPair(int type = SOCK_DGRAM) {
        int fd[2];
        CHECK(::socketpair(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, fd) == 0);
        core.reset(fd[0]); host.reset(fd[1]);
    }
    bool core_end_open() { return ::send(host(), "", 1, MSG_NOSIGNAL) == 1; }
};

// As on iOS when `ios`: Core puts the address family before each packet and
// leaves the descriptor to the adapter.
class PhoneClient : public pyxis_ovpn {
public:
    explicit PhoneClient(bool ios) { core_retains_tun = ios; }
};

static void check_phone_packet_flow(bool ios) {
    PacketPair pair;
    {
        PhoneClient client(ios);
        openvpn_io::io_context context;
        PacketParent parent;
        auto config = openvpn::TunBuilderClient::ClientConfig::new_obj();
        config->builder = &client;
        config->frame = openvpn::frame_init_simple(2048);
        config->stats = new openvpn::SessionStats();
        config->tun_prop.mtu = 1400;
        config->tun_prop.mtu_max = 9000;
        config->retain_sd = ios;
        config->tun_prefix = ios;
        WaitingTransport transport(nullptr, openvpn::Protocol(openvpn::Protocol::UDPv4), context, {});
        auto tun = config->new_tun_client_obj(context, parent, &transport);
        openvpn::OptionList options;
        options.parse_from_config(test_tun_source(2), nullptr);
        options.update_map();
        openvpn::CryptoDCSettings crypto;
        std::thread engine([&] { tun->tun_start(options, transport, crypto); });
        const auto offer = review(&client);
        CHECK(pyxis_ovpn_tun_approve_packets(&client, offer.generation, pair.core()) == PYXIS_OK);
        pair.core.reset();
        engine.join();
        CHECK(parent.connected && !parent.failed && client.read_offer().state == PYXIS_TUN_HANDED_OFF);

        for (const bool ipv6 : {false, true}) {
            std::vector<unsigned char> packet(ipv6 ? 40 : 20);
            packet[0] = ipv6 ? 0x60 : 0x45;
            std::vector<unsigned char> datagram;
            if (ios) datagram = {0, 0, 0, static_cast<unsigned char>(ipv6 ? PF_INET6 : PF_INET)};
            datagram.insert(datagram.end(), packet.begin(), packet.end());

            // From the phone to the server.
            parent.packet.clear();
            CHECK(::send(pair.host(), datagram.data(), datagram.size(), 0) == static_cast<ssize_t>(datagram.size()));
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (parent.packet.empty() && std::chrono::steady_clock::now() < deadline) {
                context.poll();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            CHECK(parent.packet == packet);

            // From the server to the phone, twice: a datagram each.
            for (int copy = 0; copy < 2; ++copy) {
                openvpn::BufferAllocated buffer(256, 0);
                buffer.init_headroom(64);
                buffer.write(packet.data(), packet.size());
                CHECK(tun->tun_send(buffer));
            }
            for (int copy = 0; copy < 2; ++copy) {
                std::array<unsigned char, 256> received;
                const auto size = ::recv(pair.host(), received.data(), received.size(), 0);
                CHECK(size == static_cast<ssize_t>(datagram.size()));
                CHECK(std::equal(datagram.begin(), datagram.end(), received.begin()));
            }
        }
        CHECK(!parent.failed);
        tun->stop();
        context.poll();
        CHECK(client.read_offer().state == PYXIS_TUN_CLOSED);
        CHECK(pair.core_end_open() == ios); // Core closes it, or leaves it to the adapter.
    }
    CHECK(!pair.core_end_open());
}

static void check_phone_packets() {
    pyxis_ovpn client;
    configure_test_tun(client, test_tun_source(2));
    int received = -1;
    std::thread engine([&] { received = client.tun_builder_establish(); });
    const auto offer = review(&client);
    PacketPair stream(SOCK_STREAM), sequenced(SOCK_SEQPACKET), good;
    for (const auto &wrong : {new_socket(AF_INET, SOCK_DGRAM), new_socket(AF_UNIX, SOCK_DGRAM)})
        CHECK(pyxis_ovpn_tun_approve_packets(&client, offer.generation, wrong()) == PYXIS_UNSUPPORTED);
    CHECK(pyxis_ovpn_tun_approve_packets(&client, offer.generation, stream.core()) == PYXIS_UNSUPPORTED);
    CHECK(pyxis_ovpn_tun_approve_packets(&client, offer.generation, sequenced.core()) == PYXIS_UNSUPPORTED);
    CHECK(pyxis_ovpn_tun_approve(&client, offer.generation, good.core()) == PYXIS_UNSUPPORTED);
    CHECK(pyxis_ovpn_tun_approve_packets(&client, offer.generation + 1, good.core()) == PYXIS_INVALID_STATE);
    CHECK(pyxis_ovpn_tun_approve_packets(&client, offer.generation, good.core()) == PYXIS_OK);
    engine.join();
    openvpn::ScopedFD handed(received);
    CHECK(handed.defined() && handed() != good.core() && same_file(handed(), good.core()));
    CHECK(::fcntl(handed(), F_GETFD) & FD_CLOEXEC);
    check_phone_packet_flow(false);
    check_phone_packet_flow(true);
    std::puts("Phone packets: wrong descriptors refused, packets both ways with and without the family header, and who closes passed.");
}
