// Compile the same engine/shim implementation so private callback ownership is
// exercised without adding synthetic inputs to the ordinary shared library.
#include "adapter.cpp"
#include <cstdio>
#include <cstdlib>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "TUN check failed at line %d: %s\n", __LINE__, #expr); std::exit(1); } } while (false)

static pyxis_tun_offer review(pyxis_ovpn *client) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    pyxis_tun_offer offer{};
    do {
        CHECK(pyxis_ovpn_tun_read(client, &offer) == PYXIS_OK);
        if (offer.state == PYXIS_TUN_REVIEW) return offer;
        CHECK(offer.state == PYXIS_TUN_EMPTY || offer.state == PYXIS_TUN_BUILDING);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (std::chrono::steady_clock::now() < deadline);
    CHECK(false);
    return {};
}
class TimedClient : public NegotiatingClient {
public:
    TimedClient() : NegotiatingClient(std::chrono::milliseconds(20)) {}
    void event(const api::Event &) override {}
    void acc_event(const api::AppCustomControlMessageEvent &) override {}
    void log(const api::LogInfo &) override {}
    bool pause_on_connection_timeout() override { return false; }
    void external_pki_cert_request(api::ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(api::ExternalPKISignRequest &request) override { request.error = true; }
    openvpn::TransportClientFactory *new_transport_factory(const openvpn::ExternalTransport::Config &config) override {
        return new WaitingTransportFactory(config.protocol);
    }
};

#include "test_tun_fd.hpp"
#ifndef PYXIS_OVPN_PHONE
#include "test_tun_format.hpp"
static void check_linux_sockets();
#include "test_tun_linux.hpp"
#endif
#include "test_push_policy.hpp"
#include "test_auth.hpp"
#include "test_remote.hpp"
#include "test_proxy_pin.hpp"
#include "test_socket_gate.hpp"
#ifdef PYXIS_OVPN_PHONE
#include "test_phone.hpp"
#else
#include "test_socket_linux.hpp"
#endif
#include "test_connection.hpp"
#include "test_failure.hpp"
#include "test_refused_sign_in.hpp"

int main(int argc, char **argv) {
#ifndef PYXIS_OVPN_PHONE
    if (argc == 2 && std::strcmp(argv[1], "--linux-lab") == 0) return tun_lab::run();
#endif
    CHECK(argc == 2);
    initialize();
    check_connection_observation();
    check_failure_projection();
    check_remote_selection(argv[1]);
    check_proxy_pin(argv[1]);
    check_socket_gate();
    check_auth_exchange(argv[1]);
    check_control_policy(argv[1]);
    check_refused_sign_in(argv[1]);
#ifdef PYXIS_OVPN_PHONE
    check_phone_sockets();
    check_phone_packets();
#else
    tun_lab::check_packets();
    check_linux_tun_format();
#endif
    check_descriptor_handoff();
    pyxis_ovpn client;
    configure_test_tun(client);
    const auto partial = client.read_offer();
    CHECK(partial.state == PYXIS_TUN_BUILDING && !partial.address_count && !partial.route_count && !partial.dns_count);
    std::thread engine([&] { CHECK(client.tun_builder_establish() == -1); });
    const auto first = review(&client);
    CHECK(first.generation == 1 && first.error == PYXIS_TUN_NO_ERROR);
    CHECK(first.mtu == 1400 && first.route_metric == 20);
    CHECK(first.address_count == 2 && first.route_count == 3 && first.dns_count == 2);
    CHECK(first.addresses[0].local.family == 4 && first.addresses[0].local.bytes[3] == 2 && first.addresses[0].prefix == 24);
    CHECK(first.addresses[0].gateway.bytes[3] == 1 && !first.addresses[0].net30);
    CHECK(first.addresses[1].local.family == 6 && first.addresses[1].local.bytes[15] == 2 && first.addresses[1].prefix == 64);
    CHECK(first.addresses[1].gateway.bytes[15] == 1);
    CHECK(first.remote.family == 4 && first.remote.bytes[0] == 198 && first.remote.bytes[3] == 1);
    CHECK(first.redirect_ipv4 && first.redirect_ipv6 && first.allow_ipv4 && first.allow_ipv6 && !first.allow_local_dns);
    bool exclusion = false, include = false, ipv6 = false;
    for (uint32_t i = 0; i < first.route_count; ++i) {
        const auto &route = first.routes[i];
        if (route.exclude) { CHECK(route.network.bytes[0] == 192 && route.prefix == 24 && route.metric == 40); exclusion = true; }
        else if (route.network.family == 4) { CHECK(route.network.bytes[1] == 20 && route.prefix == 16 && route.metric == 30); include = true; }
        else { CHECK(route.prefix == 64); ipv6 = true; }
    }
    CHECK(exclusion && include && ipv6);
    CHECK(pyxis_ovpn_tun_reject(&client, first.generation + 1) == PYXIS_INVALID_STATE);
    CHECK(pyxis_ovpn_tun_reject(&client, 0) == PYXIS_INVALID_ARGUMENT);
    CHECK(client.read_offer().state == PYXIS_TUN_REVIEW);
    CHECK(pyxis_ovpn_tun_reject(&client, first.generation) == PYXIS_OK);
    engine.join();
    CHECK(client.read_offer().state == PYXIS_TUN_REJECTED && !client.read_offer().route_count);
    CHECK(pyxis_ovpn_tun_reject(&client, first.generation) == PYXIS_INVALID_STATE);
    configure_test_tun(client);
    engine = std::thread([&] { CHECK(client.tun_builder_establish() == -1); });
    const auto second = review(&client);
    CHECK(second.generation == first.generation + 1);
    CHECK(pyxis_ovpn_tun_reject(&client, first.generation) == PYXIS_INVALID_STATE);
    // A callback after sealing invalidates the whole proposal and wakes the engine.
    CHECK(!client.tun_builder_set_mtu(1500));
    engine.join();
    CHECK(client.read_offer().state == PYXIS_TUN_INVALID && client.read_offer().error == PYXIS_TUN_BAD_ORDER);
    CHECK(first.mtu == 1400 && first.route_count == 3); // Caller owns its earlier copy.

    configure_test_tun(client);
    CHECK(!client.tun_builder_set_allow_family(AF_UNIX, true));
    CHECK(!client.tun_builder_set_mtu(1500));
    CHECK(client.tun_builder_establish() == -1 && client.read_offer().error == PYXIS_TUN_BAD_VALUE);
    configure_test_tun(client);
    CHECK(!client.tun_builder_add_route("10.20.0.1", 16, -1, false));
    CHECK(client.tun_builder_establish() == -1);
    configure_test_tun(client);
    CHECK(!client.tun_builder_add_address("::1", 32, "", false, false));
    CHECK(client.read_offer().state == PYXIS_TUN_INVALID);
    configure_test_tun(client);
    CHECK(client.tun_builder_set_mtu(1000));
    CHECK(client.tun_builder_establish() == -1 && client.read_offer().state == PYXIS_TUN_INVALID);
    configure_test_tun(client);
    for (uint32_t i = 3; i < PYXIS_TUN_MAX_ROUTES; ++i) CHECK(client.tun_builder_add_route("172.16.0.0", 16, -1, false));
    CHECK(!client.tun_builder_add_route("172.16.0.0", 16, -1, false));
    CHECK(client.read_offer().error == PYXIS_TUN_LIMIT && !client.read_offer().route_count);

    // Domains the server names as its own reach the reviewed offer, bounded
    // and without repeats.
    const auto domains_of = [&](const std::string &push) {
        configure_test_tun(client, std::string(tun_fixture) + push);
        std::thread engine([&] { CHECK(client.tun_builder_establish() == -1); });
        const auto offer = review(&client);
        CHECK(pyxis_ovpn_tun_reject(&client, offer.generation) == PYXIS_OK);
        engine.join();
        return offer;
    };
    auto offer = domains_of("dhcp-option DOMAIN corp.example\ndhcp-option DOMAIN-SEARCH lab.example\ndhcp-option DOMAIN corp.example\n");
    CHECK(offer.domain_count == 2 && offer.dns_count == 2);
    CHECK(std::strcmp(offer.domains[0], "corp.example") == 0 && std::strcmp(offer.domains[1], "lab.example") == 0);
    std::string many;
    for (unsigned i = 0; i < PYXIS_TUN_MAX_DOMAINS + 2; ++i) many += "dhcp-option DOMAIN d" + std::to_string(i) + ".example\n";
    offer = domains_of(many);
    CHECK(offer.domain_count == PYXIS_TUN_MAX_DOMAINS && std::strcmp(offer.domains[63], "d63.example") == 0);
    openvpn::DnsOptions dns;
    for (const char *extra : {"dhcp-option PROXY_HTTP proxy.invalid 8080\n"}) {
        bool failed = false;
        try { configure_test_tun(client, std::string(tun_fixture) + extra); }
        catch (...) { failed = true; }
        CHECK(failed && client.read_offer().state == PYXIS_TUN_INVALID && client.read_offer().error == PYXIS_TUN_UNSUPPORTED);
        CHECK(client.tun_builder_establish() == -1);
    }
    configure_test_tun(client);
    dns = {};
    dns.servers[1].transport = openvpn::DnsServer::Transport::TLS;
    CHECK(!client.tun_builder_set_dns_options(dns));
    CHECK(client.read_offer().error == PYXIS_TUN_UNSUPPORTED);
    configure_test_tun(client);
    dns = {};
    for (unsigned i = 0; i < PYXIS_TUN_MAX_DNS; ++i) dns.servers[1].addresses.emplace_back("10.8.0.1");
    CHECK(!client.tun_builder_set_dns_options(dns)); // Two resolvers were already captured.
    CHECK(client.read_offer().error == PYXIS_TUN_LIMIT);

    // Core's legacy net30 interpretation must survive the POD copy. Like many
    // 2.x servers, this push has no topology or tun-mtu, so Core never sets one.
    configure_test_tun(client, "ifconfig 10.8.0.6 10.8.0.5\ndhcp-option DNS 10.8.0.1\n", 0);
    engine = std::thread([&] { CHECK(client.tun_builder_establish() == -1); });
    const auto net30 = review(&client);
    CHECK(net30.address_count == 1 && net30.addresses[0].net30 && net30.addresses[0].prefix == 30 && net30.addresses[0].gateway.bytes[3] == 5);
    CHECK(net30.mtu == 1500);
    CHECK(pyxis_ovpn_tun_reject(&client, net30.generation) == PYXIS_OK);
    engine.join();

    // The profile's tun-mtu holds only when the server pushes none.
    for (const auto &[pushed, mtu] : std::vector<std::pair<std::string, uint32_t>>{{"", 1300}, {"tun-mtu 1400\n", 1400}}) {
        configure_test_tun(client, "ifconfig 10.8.0.6 10.8.0.5\ndhcp-option DNS 10.8.0.1\n" + pushed, 1300);
        engine = std::thread([&] { CHECK(client.tun_builder_establish() == -1); });
        const auto sized = review(&client);
        CHECK(sized.mtu == mtu);
        CHECK(pyxis_ovpn_tun_reject(&client, sized.generation) == PYXIS_OK);
        engine.join();
    }

    TimedClient timed;
    configure_test_tun(timed);
    CHECK(timed.tun_builder_establish() == -1 && timed.read_offer().state == PYXIS_TUN_TIMED_OUT);
    CHECK(!timed.reject_offer(timed.read_offer().generation));

    configure_test_tun(client);
    engine = std::thread([&] { CHECK(client.tun_builder_establish() == -1); });
    const auto closing = review(&client);
    client.tun_builder_teardown(true);
    engine.join();
    CHECK(client.read_offer().state == PYXIS_TUN_CLOSED && !client.read_offer().address_count);
    CHECK(pyxis_ovpn_tun_reject(&client, closing.generation) == PYXIS_INVALID_STATE);
    configure_test_tun(client);
    CHECK(client.tun_builder_get_local_networks(false).empty());
    CHECK(client.read_offer().state == PYXIS_TUN_INVALID && client.read_offer().error == PYXIS_TUN_UNSUPPORTED);

    for (int i = 0; i < 20; ++i) {
        auto *owned = new pyxis_ovpn();
        std::atomic<bool> returned{false};
        owned->worker = std::thread([&] {
            configure_test_tun(*owned);
            CHECK(owned->tun_builder_establish() == -1);
            returned.store(true);
        });
        (void)review(owned);
        // The worker is blocked inside a real builder callback, not an idle thread.
        CHECK(pyxis_ovpn_destroy(owned) == PYXIS_OK);
        CHECK(returned.load());
    }
    CHECK(pyxis_ovpn_cancel(&client) == PYXIS_OK);
    CHECK(!client.tun_builder_new() && client.read_offer().state == PYXIS_TUN_CANCELLED);
    std::puts("OpenVPN TUN negotiation: Core callbacks, bounded proposals, stale responses, rejection, timeout, and joined cancellation passed.");
}
