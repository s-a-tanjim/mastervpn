#pragma once
#ifndef PYXIS_OVPN_TEST_TRANSPORT
#error "Synthetic negotiation is only for test targets."
#endif

inline constexpr const char *tun_fixture =
    "topology subnet\nifconfig 10.8.0.2 255.255.255.0\nroute-gateway 10.8.0.1\n"
    "ifconfig-ipv6 fd00::2/64 fd00::1\n"
    "route 10.20.0.0 255.255.0.0 vpn_gateway 30\n"
    "route-ipv6 fd00:20::/64\nroute 192.0.2.0 255.255.255.0 net_gateway 40\n"
    "route-metric 20\nredirect-gateway def1 ipv6\n"
    "dhcp-option DNS 10.8.0.1\ndhcp-option DNS6 fd00::1\n"
    "block-outside-dns\ntun-mtu 1400\n";

inline std::string test_tun_source(uint32_t fixture) {
    std::string source = tun_fixture;
    if (fixture == 2) {
        const std::string excluded = "route 192.0.2.0 255.255.255.0 net_gateway 40\n";
        source.erase(source.find(excluded), excluded.size());
    }
    return source;
}

// mtu 0 is the real client without tun-mtu: Core then never calls set_mtu.
inline void configure_test_tun(openvpn::TunBuilderBase &builder, const std::string &source = tun_fixture, unsigned mtu = 1500) {
    openvpn::OptionList options;
    openvpn::OptionList::Limits limits("Test proposal too large", 128 * 1024, 64, 16, 16384, 64);
    options.parse_from_config(source, &limits);
    options.update_map();
    openvpn::TunProp::Config config;
    config.mtu = mtu;
    config.mtu_max = 9000;
    config.google_dns_fallback = false;
    if (!builder.tun_builder_new()) throw std::runtime_error("Test negotiation could not start");
    openvpn::TunProp::configure_builder(&builder, nullptr, nullptr,
        openvpn::IP::Addr::from_string("198.51.100.1"), config, options, nullptr, true);
}
