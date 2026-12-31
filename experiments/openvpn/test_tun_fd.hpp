#pragma once
#include <future>
#include <poll.h>
#include <openvpn/frame/frame_init.hpp>

// A pipe tests descriptor lifetime without creating a network device. It is
// accepted only by the separately compiled test entry point, never by approve.
struct TestPipe {
    openvpn::ScopedFD reader, writer;
    TestPipe() {
        int fd[2];
        CHECK(::pipe2(fd, O_CLOEXEC | O_NONBLOCK) == 0);
        reader.reset(fd[0]); writer.reset(fd[1]);
    }
    bool has_reader() {
        struct pollfd value{writer(), POLLOUT, 0};
        CHECK(::poll(&value, 1, 0) == 1);
        return !(value.revents & POLLERR);
    }
};

// The build's one way to lend Core a descriptor.
#ifdef PYXIS_OVPN_PHONE
static constexpr auto approve_tun = pyxis_ovpn_tun_approve_packets;
#else
static constexpr auto approve_tun = pyxis_ovpn_tun_approve;
#endif

class GatedClient : public pyxis_ovpn {
    void test_before_handoff() override {
        entered.set_value();
        CHECK(resume.get_future().wait_for(std::chrono::seconds(3)) == std::future_status::ready);
    }
public:
    std::promise<void> entered, resume;
};

struct PacketParent : openvpn::TunClientParent {
    bool connected = false, failed = false, fail_setup = false;
    std::vector<unsigned char> packet;
    void tun_recv(openvpn::BufferAllocated &buf) override { packet.assign(buf.c_data(), buf.c_data() + buf.size()); }
    void tun_error(const openvpn::Error::Type, const std::string &) override { failed = true; }
    void tun_pre_tun_config() override {}
    void tun_pre_route_config() override {}
    void tun_connected() override {
        if (fail_setup) throw std::runtime_error("Injected setup failure after fd adoption");
        connected = true;
    }
};

static void check_core_descriptor_consumer(bool fail_setup) {
    pyxis_ovpn builder;
    TestPipe pipe;
    openvpn_io::io_context context;
    PacketParent parent;
    parent.fail_setup = fail_setup;
    auto config = openvpn::TunBuilderClient::ClientConfig::new_obj();
    config->builder = &builder;
    config->frame = openvpn::frame_init_simple(2048);
    config->stats = new openvpn::SessionStats();
    config->n_parallel = 1;
    config->tun_prop.mtu = 1400;
    config->tun_prop.mtu_max = 9000;
    WaitingTransport transport(nullptr, openvpn::Protocol(openvpn::Protocol::UDPv4), context, {});
    auto tun = config->new_tun_client_obj(context, parent, &transport);
    openvpn::OptionList options;
    options.parse_from_config(test_tun_source(2), nullptr);
    options.update_map();
    openvpn::CryptoDCSettings crypto;
    std::thread engine([&] { tun->tun_start(options, transport, crypto); });
    auto offer = review(&builder);
    CHECK(pyxis_ovpn_test_approve_pipe(&builder, offer.generation, pipe.reader()) == PYXIS_OK);
    pipe.reader.reset();
    engine.join();
    if (fail_setup) {
        CHECK(parent.failed && !parent.connected && !pipe.has_reader());
        CHECK(builder.read_offer().state == PYXIS_TUN_CLOSED);
        return;
    }
    CHECK(parent.connected && !parent.failed);
    CHECK(builder.read_offer().state == PYXIS_TUN_HANDED_OFF && pipe.has_reader());
    // Exercise the real upstream TunBuilderClient/TunIO reader and its stop path.
    const unsigned char packet[20] = {0x45, 0, 0, 20};
    CHECK(::write(pipe.writer(), packet, sizeof(packet)) == sizeof(packet));
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (parent.packet.empty() && std::chrono::steady_clock::now() < deadline) {
        context.poll();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK(parent.packet == std::vector<unsigned char>(packet, packet + sizeof(packet)));
    CHECK(!parent.failed);
    tun->stop();
    context.poll();
    CHECK(!pipe.has_reader() && builder.read_offer().state == PYXIS_TUN_CLOSED);
}

static void check_descriptor_handoff() {
    // Hold the worker at the point before it can claim the queued descriptor.
    for (int mode = 0; mode < 4; ++mode) {
        GatedClient client;
        TestPipe pipe;
        int received = -2;
        configure_test_tun(client, test_tun_source(2));
        std::thread engine([&] { received = client.tun_builder_establish(); });
        auto offer = review(&client);
        CHECK(approve_tun(nullptr, offer.generation, pipe.reader()) == PYXIS_INVALID_ARGUMENT);
        CHECK(approve_tun(&client, 0, pipe.reader()) == PYXIS_INVALID_ARGUMENT);
        CHECK(approve_tun(&client, offer.generation, -1) == PYXIS_INVALID_ARGUMENT);
        CHECK(approve_tun(&client, offer.generation, std::numeric_limits<int>::max()) == PYXIS_INVALID_ARGUMENT);
        CHECK(approve_tun(&client, offer.generation, pipe.reader()) == PYXIS_UNSUPPORTED);
        openvpn::ScopedFD wrong_device(::open("/dev/null", O_RDWR | O_CLOEXEC));
        CHECK(wrong_device.defined());
        CHECK(approve_tun(&client, offer.generation, wrong_device()) == PYXIS_UNSUPPORTED);
        CHECK(pyxis_ovpn_test_approve_pipe(&client, offer.generation, wrong_device()) == PYXIS_UNSUPPORTED);
        CHECK(::fcntl(wrong_device(), F_GETFD) >= 0);
        CHECK(pyxis_ovpn_test_approve_pipe(&client, offer.generation + 1, pipe.reader()) == PYXIS_INVALID_STATE);
        CHECK(::fcntl(pipe.reader(), F_GETFD) >= 0); // Failure never consumes the host descriptor.
        CHECK(pyxis_ovpn_test_approve_pipe(&client, offer.generation, pipe.reader()) == PYXIS_OK);
        CHECK(client.entered.get_future().wait_for(std::chrono::seconds(2)) == std::future_status::ready);
        const auto pending = client.read_offer();
        CHECK(pending.state == PYXIS_TUN_APPROVED && !pending.address_count && !pending.route_count);
        CHECK(pyxis_ovpn_test_approve_pipe(&client, offer.generation, pipe.reader()) == PYXIS_INVALID_STATE);
        CHECK(pyxis_ovpn_tun_reject(&client, offer.generation) == PYXIS_INVALID_STATE);
        pipe.reader.reset();
        CHECK(pipe.has_reader());
        if (mode == 0) client.cancel_offer();
        if (mode == 1) client.tun_builder_teardown(true);
        if (mode == 2) CHECK(!client.tun_builder_set_mtu(1500));
        if (mode < 3) CHECK(!pipe.has_reader()); // Queued ownership closes before worker resumes.
        client.resume.set_value();
        engine.join();
        if (mode < 3) CHECK(received == -1);
        else {
            CHECK(received >= 0 && (::fcntl(received, F_GETFD) & FD_CLOEXEC));
            CHECK(client.read_offer().state == PYXIS_TUN_HANDED_OFF);
            client.cancel_offer();
            CHECK(::fcntl(received, F_GETFD) >= 0 && pipe.has_reader()); // Consumer owns it now.
            CHECK(::close(received) == 0);
            CHECK(!pipe.has_reader());
        }
    }
    // Simultaneous host approval and cancellation must produce exactly one owner.
    for (int iteration = 0; iteration < 40; ++iteration) {
        pyxis_ovpn client;
        TestPipe pipe;
        configure_test_tun(client, test_tun_source(2));
        int received = -2;
        std::thread engine([&] { received = client.tun_builder_establish(); });
        const auto offer = review(&client);
        std::thread cancel([&] { client.cancel_offer(); });
        const int result = pyxis_ovpn_test_approve_pipe(&client, offer.generation, pipe.reader());
        CHECK(result == PYXIS_OK || result == PYXIS_INVALID_STATE);
        cancel.join(); engine.join();
        pipe.reader.reset();
        if (received >= 0) CHECK(::close(received) == 0);
        CHECK(!pipe.has_reader());
    }
    TimedClient expired;
    TestPipe pipe;
    configure_test_tun(expired, test_tun_source(2));
    CHECK(expired.tun_builder_establish() == -1);
    CHECK(expired.approve_offer(expired.read_offer().generation, pipe.reader(), true) == PYXIS_INVALID_STATE);
    pipe.reader.reset();
    CHECK(!pipe.has_reader());
    check_core_descriptor_consumer(false);
    check_core_descriptor_consumer(true);
    std::puts("OpenVPN TUN ownership: queued rollback, cancellation races, and real Core descriptor read/close passed.");
}
