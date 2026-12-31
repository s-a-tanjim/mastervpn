#pragma once

// The pin of a proxy: what it accepts, and what Core and the host then see.
static void check_proxy_pin(const char *fixture) {
    static_assert(sizeof(pyxis_proxy) == 72);
    static_assert(offsetof(pyxis_proxy, remote_index) == 28 && offsetof(pyxis_proxy, sign_in) == 32);
    static_assert(offsetof(pyxis_proxy, username) == 40 && offsetof(pyxis_proxy, password) == 56);
    std::ifstream input(fixture);
    std::string source((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    const std::string remote = "remote 198.51.100.1 1194";
    source.replace(source.find(remote), remote.size(), "remote vpn.example.com 443 tcp\nremote 198.51.100.1 1194 udp");
    const auto make = [&] {
        pyxis_profile_info info{};
        pyxis_ovpn *client = nullptr;
        CHECK(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(source.data()), source.size(), 0, &info, &client) == PYXIS_OK);
        return std::unique_ptr<pyxis_ovpn, decltype(&pyxis_ovpn_destroy)>(client, pyxis_ovpn_destroy);
    };
    const pyxis_transport_target address{{4, {192, 0, 2, 8}}, 3128, PYXIS_TRANSPORT_TCP};
    const auto pin = [&](pyxis_ovpn *client, uint32_t sign_in, const std::string &user, const std::string &pass,
                         const pyxis_transport_target &target, uint32_t index = 0) {
        const pyxis_proxy proxy{target, index, sign_in, reinterpret_cast<const uint8_t *>(user.data()), user.size(),
            reinterpret_cast<const uint8_t *>(pass.data()), pass.size()};
        return pyxis_ovpn_transport_pin_proxy(client, &proxy);
    };
    auto client = make();
    for (const auto &[sign_in, user, pass] : std::vector<std::tuple<uint32_t, std::string, std::string>>{
        {PYXIS_PROXY_NONE, "user", "pass"}, {PYXIS_PROXY_DIGEST, "", ""}, {PYXIS_PROXY_DIGEST, "user", ""},
        {PYXIS_PROXY_BASIC, "", "pass"}, {PYXIS_PROXY_BASIC, "a:b", "pass"}, {PYXIS_PROXY_DIGEST, "a\"b", "pass"},
        {PYXIS_PROXY_DIGEST, "a\\b", "pass"}, {PYXIS_PROXY_BASIC, "a\r\nHost: b", "pass"}, {PYXIS_PROXY_BASIC, "a", "b\n"},
        {PYXIS_PROXY_BASIC, std::string(256, 'a'), "pass"}, {PYXIS_PROXY_BASIC, "a", std::string("b\0c", 3)}, {3, "user", "pass"}})
        CHECK(pin(client.get(), sign_in, user, pass, address) == PYXIS_INVALID_ARGUMENT);
    auto bad = address; bad.remote.bytes[0] = 127;
    CHECK(pin(client.get(), PYXIS_PROXY_NONE, "", "", bad) == PYXIS_INVALID_ARGUMENT);
    bad = address; bad.protocol = PYXIS_TRANSPORT_UDP;
    CHECK(pin(client.get(), PYXIS_PROXY_NONE, "", "", bad) == PYXIS_INVALID_PROFILE);
    CHECK(pin(client.get(), PYXIS_PROXY_NONE, "", "", address, 1) == PYXIS_INVALID_PROFILE); // A UDP remote.
    CHECK(pin(client.get(), PYXIS_PROXY_NONE, "", "", address, 2) == PYXIS_INVALID_PROFILE);
    CHECK(!client->remote_override_enabled());
    CHECK(pin(client.get(), PYXIS_PROXY_DIGEST, "user", "p:a\"ss", address) == PYXIS_OK);
    CHECK(pin(client.get(), PYXIS_PROXY_NONE, "", "", address) == PYXIS_INVALID_STATE);
    CHECK(pyxis_ovpn_transport_pin_resolved(client.get(), 0, &address) == PYXIS_INVALID_STATE);
    // Core keeps the server's name for the proxy and has no address for it.
    const auto override = client->remotes.get();
    CHECK(override.host == "vpn.example.com" && override.port == "443" && override.ip.empty() && override.proto == "tcp-client");
    api::MyRemoteOverride bridge;
    bridge.set_parent(client.get());
    const auto item = bridge.get();
    CHECK(item && item->server_host == "vpn.example.com" && item->transport_protocol.is_tcp());
    CHECK(client->remotes.target().remote.bytes[3] == 8 && client->remotes.target().port == 3128);
    // An answered challenge needs the same proxy, and says so for a direct pin.
    auto same = make(), direct = make(), elsewhere = make();
    CHECK(pin(same.get(), PYXIS_PROXY_DIGEST, "user", "pass", address) == PYXIS_OK);
    pyxis_transport_target resolved{{4, {192, 0, 2, 8}}, 443, PYXIS_TRANSPORT_TCP};
    CHECK(pyxis_ovpn_transport_pin_resolved(direct.get(), 0, &resolved) == PYXIS_OK);
    auto other = address; other.remote.bytes[3] = 9;
    CHECK(pin(elsewhere.get(), PYXIS_PROXY_NONE, "", "", other) == PYXIS_OK);
    CHECK(client->remotes.same_selection(same->remotes));
    CHECK(!client->remotes.same_selection(direct->remotes) && !client->remotes.same_selection(elsewhere->remotes));
}
