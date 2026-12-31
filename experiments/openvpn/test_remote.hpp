#pragma once
#include <fstream>
#include <iterator>

static void check_remote_selection(const char *fixture) {
    static_assert(sizeof(pyxis_transport_target) == 28);
    static_assert(offsetof(pyxis_transport_target, port) == 20);
    static_assert(offsetof(pyxis_transport_target, protocol) == 24);
    std::ifstream input(fixture);
    const std::string source((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    const auto make = [](const std::string &text) {
        pyxis_profile_info info{};
        pyxis_ovpn *client = nullptr;
        CHECK(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(text.data()), text.size(), 0, &info, &client) == PYXIS_OK);
        return std::unique_ptr<pyxis_ovpn, decltype(&pyxis_ovpn_destroy)>(client, pyxis_ovpn_destroy);
    };
    const auto replace = [&](const std::string &from, const std::string &to) {
        auto text = source;
        text.replace(text.find(from), from.size(), to);
        return text;
    };
    const pyxis_transport_target v4{{4, {198, 51, 100, 1}}, 1194, PYXIS_TRANSPORT_UDP};
    pyxis_transport_target v6{{6, {0x20, 0x01, 0x0d, 0xb8}}, 443, PYXIS_TRANSPORT_TCP};
    v6.remote.bytes[15] = 2;
    auto client = make(source + "remote 2001:db8::2 443 tcp6-client\n");
    CHECK(!client->remote_override_enabled());
    CHECK(pyxis_ovpn_transport_pin(nullptr, &v4) == PYXIS_INVALID_ARGUMENT);
    CHECK(pyxis_ovpn_transport_pin(client.get(), nullptr) == PYXIS_INVALID_ARGUMENT);
    auto other = v4; other.port = 443;
    CHECK(pyxis_ovpn_transport_pin(client.get(), &other) == PYXIS_INVALID_PROFILE);
    other = v4; other.protocol = PYXIS_TRANSPORT_TCP;
    CHECK(pyxis_ovpn_transport_pin(client.get(), &other) == PYXIS_INVALID_PROFILE);
    other = v4; other.remote.bytes[3] = 2;
    CHECK(pyxis_ovpn_transport_pin(client.get(), &other) == PYXIS_INVALID_PROFILE);
    for (int mutation = 0; mutation < 7; ++mutation) {
        other = v4;
        switch (mutation) {
        case 0: other.remote.family = 0; break;
        case 1: other.remote.bytes[4] = 1; break;
        case 2: other.port = 0; break;
        case 3: other.port = 65536; break;
        case 4: other.protocol = 1; break;
        case 5: other.remote.bytes[0] = 127; break;
        case 6: other.remote.bytes[0] = 224; break;
        }
        CHECK(pyxis_ovpn_transport_pin(client.get(), &other) == PYXIS_INVALID_ARGUMENT);
    }
    other = v6;
    CHECK(pyxis_ovpn_transport_pin(client.get(), &other) == PYXIS_OK);
    other = {}; // Borrowed input is no longer needed.
    CHECK(client->remote_override_enabled());
    CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_INVALID_STATE);
    // Exercise Core's own bridge and endpoint construction, without a socket.
    api::MyRemoteOverride bridge;
    bridge.set_parent(client.get());
    for (int attempt = 0; attempt < 4; ++attempt) {
        const auto item = bridge.get();
        CHECK(item && !item->need_resolve() && item->res_addr_list->size() == 1);
        CHECK(item->server_host == "2001:db8::2" && item->server_port == "443");
        CHECK(item->transport_protocol.is_tcp() && item->transport_protocol.is_ipv6());
        openvpn_io::ip::tcp::endpoint endpoint;
        CHECK(item->get_endpoint(endpoint, 0));
        CHECK(endpoint.address().to_string() == "2001:db8::2" && endpoint.port() == 443);
        CHECK(!item->get_endpoint(endpoint, 1));
    }
    CHECK(pyxis_ovpn_cancel(client.get()) == PYXIS_OK);
    api::RemoteOverride cancelled;
    client->remote_override(cancelled);
    CHECK(!cancelled.error.empty() && cancelled.ip.empty() && cancelled.port.empty());
    client = make(source);
    CHECK(pyxis_ovpn_cancel(client.get()) == PYXIS_OK);
    CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_INVALID_STATE);
    client = make(source);
    const uint8_t credential[] = "test";
    CHECK(pyxis_ovpn_credentials(client.get(), credential, 4, credential, 4, nullptr, 0) == PYXIS_OK);
    CHECK(pyxis_ovpn_start(client.get()) == PYXIS_OK);
    CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_INVALID_STATE);
    // Defaults and explicit overrides must match Core, including family constraints.
    for (const auto &text : {replace("proto udp\n", ""), replace("remote 198.51.100.1 1194", "remote 198.51.100.1")}) {
        client = make(text);
        CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_OK);
        api::RemoteOverride selected;
        client->remote_override(selected);
        CHECK(selected.proto == "udp4" && selected.port == "1194" && selected.ip == "198.51.100.1");
    }
    for (bool ipv6 : {false, true}) {
        for (bool tcp : {false, true}) {
            const std::string host = ipv6 ? "2001:db8::2" : "198.51.100.1";
            const std::string proto = tcp ? "tcp-client" : "udp";
            client = make(replace("remote 198.51.100.1 1194", "remote " + host + " 443 " + proto));
            auto target = ipv6 ? v6 : v4;
            target.port = 443;
            target.protocol = tcp ? PYXIS_TRANSPORT_TCP : PYXIS_TRANSPORT_UDP;
            CHECK(pyxis_ovpn_transport_pin(client.get(), &target) == PYXIS_OK);
            bridge.set_parent(client.get());
            const auto item = bridge.get();
            CHECK(!item->need_resolve());
            CHECK(item->transport_protocol.is_tcp() == tcp && item->transport_protocol.is_udp() != tcp);
            CHECK(item->transport_protocol.is_ipv6() == ipv6 && item->transport_protocol.is_ipv4() != ipv6);
            openvpn_io::ip::tcp::endpoint endpoint;
            CHECK(item->get_endpoint(endpoint, 0));
            CHECK(endpoint.address().to_string() == host && endpoint.port() == 443);
        }
    }
    for (const auto &remote : {"0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255",
            "::", "::1", "fe80::1", "fe80::1%eth0", "ff02::1", "::ffff:198.51.100.1",
            "bad_name.example", "-bad.example", "bad-.example", "bad..example", "vpn.example..", "vpn.example/path"}) {
        const auto text = replace("198.51.100.1", remote);
        pyxis_profile_info info{}; pyxis_ovpn *rejected = nullptr;
        CHECK(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(text.data()), text.size(), 0, &info, &rejected) != PYXIS_OK);
        CHECK(!rejected && !info.requires_password);
    }
    for (const auto &text : {replace("proto udp", "proto udp6"), replace("1194", "0"), replace("1194", "65536")}) {
        pyxis_profile_info info{}; pyxis_ovpn *rejected = nullptr;
        CHECK(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(text.data()), text.size(), 0, &info, &rejected) != PYXIS_OK);
        CHECK(!rejected);
    }
    for (const auto &host : {std::string(64, 'a') + ".example", std::string(254, 'a'), std::string("vpn.\xc3\xa9xample")}) {
        const auto text = replace("198.51.100.1", host);
        pyxis_profile_info info{}; pyxis_ovpn *rejected = nullptr;
        CHECK(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(text.data()), text.size(), 0, &info, &rejected) != PYXIS_OK);
        CHECK(!rejected);
    }
    // Hostnames parse without resolving; even a numeric alternative requires a
    // pin so Core can never fall through to one of the unresolved remotes.
    const auto named = replace("198.51.100.1", "vpn.example.com");
    client = make(named);
    CHECK(pyxis_ovpn_credentials(client.get(), credential, 4, credential, 4, nullptr, 0) == PYXIS_OK);
    CHECK(pyxis_ovpn_start(client.get()) == PYXIS_INVALID_STATE);
    pyxis_snapshot untouched{};
    CHECK(pyxis_ovpn_snapshot(client.get(), &untouched) == PYXIS_OK);
    CHECK(untouched.phase == PYXIS_READY && !untouched.event_count && !client->worker.joinable());
    CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_INVALID_PROFILE);
    CHECK(pyxis_ovpn_transport_pin_resolved(nullptr, 0, &v4) == PYXIS_INVALID_ARGUMENT);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, nullptr) == PYXIS_INVALID_ARGUMENT);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 1, &v4) == PYXIS_INVALID_PROFILE);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), UINT32_MAX, &v4) == PYXIS_INVALID_PROFILE);
    other = v4; other.remote.bytes[0] = 127;
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &other) == PYXIS_INVALID_ARGUMENT);
    other = v4; other.port = 443;
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &other) == PYXIS_INVALID_PROFILE);
    other = v4; other.protocol = PYXIS_TRANSPORT_TCP;
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &other) == PYXIS_INVALID_PROFILE);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &v4) == PYXIS_OK);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &v4) == PYXIS_INVALID_STATE);
    CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_INVALID_STATE);
    CHECK(pyxis_ovpn_test_prepare_auth(client.get(), 1) == PYXIS_OK);
    CHECK(pyxis_ovpn_start(client.get()) == PYXIS_OK);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &v4) == PYXIS_INVALID_STATE);
    client = make(named);
    CHECK(pyxis_ovpn_cancel(client.get()) == PYXIS_OK);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &v4) == PYXIS_INVALID_STATE);
    client = make(source);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &v4) == PYXIS_INVALID_PROFILE);
    CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_OK);
    client = make(source + "remote vpn.example.com 1194\n");
    CHECK(pyxis_ovpn_credentials(client.get(), credential, 4, credential, 4, nullptr, 0) == PYXIS_OK);
    CHECK(pyxis_ovpn_start(client.get()) == PYXIS_INVALID_STATE);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &v4) == PYXIS_INVALID_PROFILE);
    CHECK(pyxis_ovpn_transport_pin(client.get(), &v4) == PYXIS_OK);
    CHECK(client->remote_override_enabled());
    for (bool ipv6 : {false, true}) {
        for (bool tcp : {false, true}) {
            for (bool constrained : {false, true}) {
                const std::string proto = std::string(tcp ? "tcp" : "udp")
                    + (constrained ? (ipv6 ? "6" : "4") : "") + (tcp ? "-client" : "");
                client = make(replace("remote 198.51.100.1 1194", "remote vpn.example.com 443 " + proto));
                auto target = ipv6 ? v6 : v4;
                target.port = 443;
                target.protocol = tcp ? PYXIS_TRANSPORT_TCP : PYXIS_TRANSPORT_UDP;
                if (constrained) {
                    other = ipv6 ? v4 : v6;
                    other.port = target.port; other.protocol = target.protocol;
                    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &other) == PYXIS_INVALID_PROFILE);
                }
                CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &target) == PYXIS_OK);
                target = {}; // Native selection owns its copy.
                bridge.set_parent(client.get());
                for (int attempt = 0; attempt < 3; ++attempt) {
                    const auto item = bridge.get();
                    CHECK(item && !item->need_resolve() && item->res_addr_list->size() == 1);
                    CHECK(item->server_host == "vpn.example.com" && item->server_port == "443");
                    CHECK(item->transport_protocol.is_tcp() == tcp && item->transport_protocol.is_ipv6() == ipv6);
                    openvpn_io::ip::tcp::endpoint endpoint;
                    CHECK(item->get_endpoint(endpoint, 0) && !item->get_endpoint(endpoint, 1));
                    CHECK(endpoint.address().to_string() == (ipv6 ? "2001:db8::2" : "198.51.100.1") && endpoint.port() == 443);
                }
            }
        }
    }
    // A joined challenge may continue only on the same selection, even if two
    // hostname remotes happen to resolve to the same address.
    const auto multi = named + "remote second.example.com 1194\n";
    auto pending = make(multi);
    CHECK(pyxis_ovpn_transport_pin_resolved(pending.get(), 0, &v4) == PYXIS_OK);
    CHECK(pyxis_ovpn_credentials(pending.get(), credential, 4, credential, 4, nullptr, 0) == PYXIS_OK);
    CHECK(pyxis_ovpn_test_prepare_auth(pending.get(), 1) == PYXIS_OK);
    CHECK(pyxis_ovpn_start(pending.get()) == PYXIS_OK);
    pyxis_snapshot snapshot{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    do {
        CHECK(pyxis_ovpn_snapshot(pending.get(), &snapshot) == PYXIS_OK);
        if (snapshot.phase != PYXIS_RUNNING) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (std::chrono::steady_clock::now() < deadline);
    CHECK(snapshot.phase == PYXIS_FAILED && !snapshot.failure);
    pyxis_auth_offer challenge{};
    CHECK(pyxis_ovpn_auth_read(pending.get(), &challenge) == PYXIS_OK && challenge.state == PYXIS_AUTH_DYNAMIC);
    CHECK(pyxis_ovpn_auth_join(pending.get(), challenge.generation) == PYXIS_OK);
    for (int mismatch = 0; mismatch < 3; ++mismatch) {
        client = make(multi);
        other = v4;
        if (mismatch == 1) ++other.remote.bytes[3];
        if (mismatch != 2) CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), mismatch == 0 ? 1 : 0, &other) == PYXIS_OK);
        CHECK(pyxis_ovpn_auth_reply(pending.get(), challenge.generation, client.get(), credential, 4) == PYXIS_INVALID_PROFILE);
        CHECK(pending->auth.pending(challenge.generation) && !client->credentials_ready);
    }
    client = make(multi);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &v4) == PYXIS_OK);
    CHECK(pyxis_ovpn_auth_reply(pending.get(), challenge.generation, client.get(), credential, 4) == PYXIS_OK);
    CHECK(pyxis_ovpn_auth_reply(pending.get(), challenge.generation, client.get(), credential, 4) == PYXIS_INVALID_STATE);
}
