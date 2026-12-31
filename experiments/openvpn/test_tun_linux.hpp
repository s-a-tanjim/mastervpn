#pragma once
#include <spawn.h>
#include <sys/wait.h>

namespace tun_lab {
inline uint32_t sum(std::string_view bytes, uint32_t value = 0) {
    for (size_t i = 0; i < bytes.size(); i += 2) {
        value += static_cast<unsigned char>(bytes[i]) << 8;
        if (i + 1 < bytes.size()) value += static_cast<unsigned char>(bytes[i + 1]);
    }
    return value;
}
inline uint16_t checksum(uint32_t value) {
    while (value >> 16) value = (value & 65535) + (value >> 16);
    return static_cast<uint16_t>(~value);
}
inline void word(std::string &bytes, size_t offset, uint16_t value) {
    bytes[offset] = static_cast<char>(value >> 8); bytes[offset + 1] = static_cast<char>(value);
}
inline uint16_t word(std::string_view bytes, size_t offset) {
    return (static_cast<unsigned char>(bytes[offset]) << 8) | static_cast<unsigned char>(bytes[offset + 1]);
}
inline uint32_t pseudo(std::string_view packet, bool v6) {
    return v6 ? sum(packet.substr(8, 32)) + static_cast<uint32_t>(packet.size() - 40) + 58 : 0;
}
inline std::string echo(bool v6, bool reply) {
    const size_t ip = v6 ? 40 : 20;
    std::string bytes(ip + 8, '\0');
    bytes += "pyxis-kernel";
    bytes[0] = v6 ? 0x60 : 0x45;
    if (v6) {
        word(bytes, 4, bytes.size() - 40); bytes[6] = 58; bytes[7] = 64;
        bytes[8] = bytes[24] = static_cast<char>(0xfd);
        bytes[23] = reply ? 2 : 1; bytes[39] = reply ? 1 : 2;
    } else {
        word(bytes, 2, bytes.size()); bytes[8] = 64; bytes[9] = 1;
        bytes[12] = bytes[16] = 10; bytes[13] = bytes[17] = 8;
        bytes[15] = reply ? 2 : 1; bytes[19] = reply ? 1 : 2;
        word(bytes, 10, checksum(sum(std::string_view(bytes).substr(0, 20))));
    }
    bytes[ip] = static_cast<char>(v6 ? (reply ? 129 : 128) : (reply ? 0 : 8));
    word(bytes, ip + 4, 0x4d56); word(bytes, ip + 6, 7);
    word(bytes, ip + 2, checksum(sum(std::string_view(bytes).substr(ip), pseudo(bytes, v6))));
    return bytes;
}
inline bool reply(std::string_view bytes, bool v6) {
    const auto expected = echo(v6, true);
    const size_t ip = v6 ? 40 : 20;
    if (bytes.size() != expected.size() || bytes[0] != expected[0]) return false;
    if (v6) {
        if (word(bytes, 4) != bytes.size() - ip || bytes[6] != 58 || bytes.substr(8, 32) != std::string_view(expected).substr(8, 32)) return false;
    } else {
        if (word(bytes, 2) != bytes.size() || bytes[9] != 1 || checksum(sum(bytes.substr(0, ip))) != 0
            || (word(bytes, 6) & 0x3fff) || bytes.substr(12, 8) != std::string_view(expected).substr(12, 8)) return false;
    }
    return bytes[ip] == expected[ip] && bytes[ip + 1] == 0
        && bytes.substr(ip + 4) == std::string_view(expected).substr(ip + 4)
        && checksum(sum(bytes.substr(ip), pseudo(bytes, v6))) == 0;
}
inline void check_packets() {
    const std::string_view vector("\x00\x01\xf2\x03\xf4\xf5\xf6\xf7", 8);
    CHECK(checksum(sum(vector)) == 0x220d); // Fixed Internet-checksum vector, independent of echo().
    for (bool v6 : {false, true}) {
        const auto good = echo(v6, true);
        CHECK(reply(good, v6));
        CHECK(!reply(echo(v6, false), v6));
        auto bad = good; bad.back() ^= 1; CHECK(!reply(bad, v6));
        for (size_t length = 0; length < good.size(); ++length) CHECK(!reply(std::string_view(good).substr(0, length), v6));
    }
}
inline bool separate_namespace(const char *current, const char *initial) {
    struct stat a{}, b{};
    return ::stat(current, &a) == 0 && ::stat(initial, &b) == 0
        && (a.st_dev != b.st_dev || a.st_ino != b.st_ino);
}
inline bool isolated() {
    if (::geteuid() != 0
        || !separate_namespace("/proc/thread-self/ns/net", "/proc/1/ns/net")
        || !separate_namespace("/proc/thread-self/ns/mnt", "/proc/1/ns/mnt")) return false;
    auto *interfaces = ::if_nameindex();
    if (!interfaces) return false;
    bool only_loopback = true, seen = false;
    for (auto *item = interfaces; item->if_index; ++item) {
        seen = true;
        if (std::strcmp(item->if_name, "lo")) only_loopback = false;
    }
    ::if_freenameindex(interfaces);
    return seen && only_loopback;
}
inline void ip(std::initializer_list<const char *> arguments) {
    std::vector<char *> argv{const_cast<char *>("ip")};
    for (const char *value : arguments) argv.push_back(const_cast<char *>(value));
    argv.push_back(nullptr);
    pid_t child;
    CHECK(::posix_spawnp(&child, "ip", nullptr, nullptr, argv.data(), environ) == 0);
    int status; pid_t waited;
    do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    CHECK(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
inline openvpn::ScopedFD device(const char *name, unsigned flags) {
    CHECK(::if_nametoindex(name) == 0);
    openvpn::ScopedFD fd(::open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK));
    CHECK(fd.defined());
    ifreq request{};
    CHECK(std::strlen(name) < IFNAMSIZ);
    std::strcpy(request.ifr_name, name);
    request.ifr_flags = static_cast<short>(flags);
    CHECK(::ioctl(fd(), TUNSETIFF, &request) == 0);
    CHECK(std::strcmp(request.ifr_name, name) == 0 && ::if_nametoindex(name) != 0);
    return fd;
}
inline void absent(const char *name) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (::if_nametoindex(name) && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(::if_nametoindex(name) == 0);
}
inline void reject_formats() {
    for (unsigned flags : {unsigned(IFF_TUN), unsigned(IFF_TAP | IFF_NO_PI), unsigned(IFF_TUN | IFF_NO_PI | IFF_VNET_HDR),
        unsigned(IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE), unsigned(IFF_TUN | IFF_NO_PI)}) {
        auto fd = device("mvbad0", flags);
        const bool persistent = flags == (IFF_TUN | IFF_NO_PI);
        if (persistent) CHECK(::ioctl(fd(), TUNSETPERSIST, 1) == 0);
        if (flags == IFF_TUN) {
            ifreq reported{}; CHECK(::ioctl(fd(), TUNGETIFF, &reported) == 0);
            CHECK(reported.ifr_flags & IFF_NO_PI); // Actually NOFILTER: exercise the ioctl ambiguity.
        }
        pyxis_ovpn builder;
        configure_test_tun(builder, test_tun_source(2));
        std::thread engine([&] { CHECK(builder.tun_builder_establish() == -1); });
        const auto offer = review(&builder);
        CHECK(pyxis_ovpn_tun_approve(&builder, offer.generation, fd()) == PYXIS_UNSUPPORTED);
        CHECK(::fcntl(fd(), F_GETFD) >= 0 && builder.read_offer().state == PYXIS_TUN_REVIEW);
        CHECK(pyxis_ovpn_tun_reject(&builder, offer.generation) == PYXIS_OK);
        engine.join();
        if (persistent) CHECK(::ioctl(fd(), TUNSETPERSIST, 0) == 0);
        fd.reset(); absent("mvbad0");
    }
}
struct EchoParent : PacketParent {
    bool ipv4 = false, ipv6 = false;
    void tun_recv(openvpn::BufferAllocated &buffer) override {
        const std::string_view bytes(reinterpret_cast<const char *>(buffer.c_data()), buffer.size());
        ipv4 |= reply(bytes, false); ipv6 |= reply(bytes, true);
    }
};
inline void roundtrip() {
    pyxis_ovpn builder;
    auto fd = device("mvtun0", IFF_TUN | IFF_NO_PI);
    ip({"link", "set", "lo", "up"});
    ip({"address", "add", "10.8.0.2/24", "dev", "mvtun0"});
    ip({"-6", "address", "add", "fd00::2/64", "dev", "mvtun0", "nodad"});
    ip({"link", "set", "mvtun0", "mtu", "1400", "up"});
    openvpn_io::io_context context;
    EchoParent parent;
    auto config = openvpn::TunBuilderClient::ClientConfig::new_obj();
    config->builder = &builder; config->frame = openvpn::frame_init_simple(2048);
    config->stats = new openvpn::SessionStats(); config->n_parallel = 2;
    config->tun_prop.mtu = 1400; config->tun_prop.mtu_max = 9000;
    WaitingTransport transport(nullptr, openvpn::Protocol(openvpn::Protocol::UDPv4), context, {});
    auto tun = config->new_tun_client_obj(context, parent, &transport);
    openvpn::OptionList options;
    options.parse_from_config("topology subnet\nifconfig 10.8.0.2 255.255.255.0\nroute-gateway 10.8.0.1\n"
        "ifconfig-ipv6 fd00::2/64 fd00::1\nblock-outside-dns\ntun-mtu 1400\n", nullptr);
    options.update_map();
    openvpn::CryptoDCSettings crypto;
    std::thread engine([&] { tun->tun_start(options, transport, crypto); });
    const auto offer = review(&builder);
    CHECK(offer.address_count == 2 && offer.mtu == 1400);
    CHECK(pyxis_ovpn_tun_approve(&builder, offer.generation, fd()) == PYXIS_OK);
    fd.reset(); engine.join();
    CHECK(parent.connected && !parent.failed && ::if_nametoindex("mvtun0") != 0);
    for (bool v6 : {false, true}) {
        const auto request = echo(v6, false);
        openvpn::BufferAllocated packet(reinterpret_cast<const unsigned char *>(request.data()), request.size(), 0);
        CHECK(tun->tun_send(packet));
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!(parent.ipv4 && parent.ipv6) && std::chrono::steady_clock::now() < deadline) {
        context.poll();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK(parent.ipv4 && parent.ipv6 && !parent.failed);
    tun->stop(); context.poll(); absent("mvtun0");
    CHECK(builder.read_offer().state == PYXIS_TUN_CLOSED);
}
inline int run() {
    if (!isolated()) {
        std::fputs("Refusing Linux TUN lab: requires root in fresh network/mount namespaces containing only loopback.\n", stderr);
        return 2;
    }
    CHECK(::setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1) == 0);
    initialize();
    check_linux_sockets();
    reject_formats(); roundtrip();
    CHECK(isolated()); // Only loopback remains after all descriptors close.
    std::puts("Linux TUN lab passed: rejected unsupported formats, dual-stack kernel/Core echo, and device cleanup.");
    return 0;
}
} // namespace tun_lab
