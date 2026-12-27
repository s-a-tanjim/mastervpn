#pragma once

// The pin of a proxy: what it accepts, and what Core and the host then see.
static void check_proxy_pin(const char *fixture) {
    static_assert(sizeof(mvp_proxy) == 72);
    static_assert(offsetof(mvp_proxy, remote_index) == 28 && offsetof(mvp_proxy, sign_in) == 32);
    static_assert(offsetof(mvp_proxy, username) == 40 && offsetof(mvp_proxy, password) == 56);
    std::ifstream input(fixture);
    std::string source((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    const std::string remote = "remote 198.51.100.1 1194";
    source.replace(source.find(remote), remote.size(), "remote vpn.example.com 443 tcp\nremote 198.51.100.1 1194 udp");
    const auto make = [&] {
        mvp_profile_info info{};
        mvp_ovpn *client = nullptr;
        CHECK(mvp_ovpn_create(reinterpret_cast<const uint8_t *>(source.data()), source.size(), 0, &info, &client) == MVP_OK);
        return std::unique_ptr<mvp_ovpn, decltype(&mvp_ovpn_destroy)>(client, mvp_ovpn_destroy);
    };
    const mvp_transport_target address{{4, {192, 0, 2, 8}}, 3128, MVP_TRANSPORT_TCP};
    const auto pin = [&](mvp_ovpn *client, uint32_t sign_in, const std::string &user, const std::string &pass,
                         const mvp_transport_target &target, uint32_t index = 0) {
        const mvp_proxy proxy{target, index, sign_in, reinterpret_cast<const uint8_t *>(user.data()), user.size(),
            reinterpret_cast<const uint8_t *>(pass.data()), pass.size()};
        return mvp_ovpn_transport_pin_proxy(client, &proxy);
    };
    auto client = make();
    for (const auto &[sign_in, user, pass] : std::vector<std::tuple<uint32_t, std::string, std::string>>{
        {MVP_PROXY_NONE, "user", "pass"}, {MVP_PROXY_DIGEST, "", ""}, {MVP_PROXY_DIGEST, "user", ""},
        {MVP_PROXY_BASIC, "", "pass"}, {MVP_PROXY_BASIC, "a:b", "pass"}, {MVP_PROXY_DIGEST, "a\"b", "pass"},
        {MVP_PROXY_DIGEST, "a\\b", "pass"}, {MVP_PROXY_BASIC, "a\r\nHost: b", "pass"}, {MVP_PROXY_BASIC, "a", "b\n"},
        {MVP_PROXY_BASIC, std::string(256, 'a'), "pass"}, {MVP_PROXY_BASIC, "a", std::string("b\0c", 3)}, {3, "user", "pass"}})
        CHECK(pin(client.get(), sign_in, user, pass, address) == MVP_INVALID_ARGUMENT);
    auto bad = address; bad.remote.bytes[0] = 127;
    CHECK(pin(client.get(), MVP_PROXY_NONE, "", "", bad) == MVP_INVALID_ARGUMENT);
    bad = address; bad.protocol = MVP_TRANSPORT_UDP;
    CHECK(pin(client.get(), MVP_PROXY_NONE, "", "", bad) == MVP_INVALID_PROFILE);
    CHECK(pin(client.get(), MVP_PROXY_NONE, "", "", address, 1) == MVP_INVALID_PROFILE); // A UDP remote.
    CHECK(pin(client.get(), MVP_PROXY_NONE, "", "", address, 2) == MVP_INVALID_PROFILE);
    CHECK(!client->remote_override_enabled());
    CHECK(pin(client.get(), MVP_PROXY_DIGEST, "user", "p:a\"ss", address) == MVP_OK);
    CHECK(pin(client.get(), MVP_PROXY_NONE, "", "", address) == MVP_INVALID_STATE);
    CHECK(mvp_ovpn_transport_pin_resolved(client.get(), 0, &address) == MVP_INVALID_STATE);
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
    CHECK(pin(same.get(), MVP_PROXY_DIGEST, "user", "pass", address) == MVP_OK);
    mvp_transport_target resolved{{4, {192, 0, 2, 8}}, 443, MVP_TRANSPORT_TCP};
    CHECK(mvp_ovpn_transport_pin_resolved(direct.get(), 0, &resolved) == MVP_OK);
    auto other = address; other.remote.bytes[3] = 9;
    CHECK(pin(elsewhere.get(), MVP_PROXY_NONE, "", "", other) == MVP_OK);
    CHECK(client->remotes.same_selection(same->remotes));
    CHECK(!client->remotes.same_selection(direct->remotes) && !client->remotes.same_selection(elsewhere->remotes));
}
