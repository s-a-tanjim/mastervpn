#pragma once
// Core's HTTP proxy transport with a parent that keeps its outcome. Include
// after adapter.cpp.

namespace http = openvpn::HTTPProxyTransport;

struct Parent : openvpn::TransportClientParent {
    openvpn_io::io_context &context;
    std::string received, failure;
    openvpn::Error::Type code = openvpn::Error::SUCCESS;
    bool connected = false;
    explicit Parent(openvpn_io::io_context &context) : context(context) {}
    void done() { context.stop(); }
    void transport_recv(openvpn::BufferAllocated &buffer) override {
        received.append(reinterpret_cast<const char *>(buffer.c_data()), buffer.size());
        done();
    }
    void transport_needs_send() override {}
    void transport_error(const openvpn::Error::Type error, const std::string &text) override { code = error; failure = "transport: " + text; done(); }
    void proxy_error(const openvpn::Error::Type error, const std::string &text) override { code = error; failure = text; done(); }
    bool transport_is_openvpn_protocol() override { return true; }
    void transport_pre_resolve() override {}
    void transport_wait_proxy() override {}
    void transport_wait() override {}
    void transport_connecting() override { connected = true; }
    bool is_keepalive_enabled() const override { return false; }
    void disable_keepalive(unsigned int &, unsigned int &) override {}
};

// `sign_in` is an PYXIS_PROXY_ value; the options are those of
// pyxis_ovpn_transport_pin_proxy.
static openvpn::TransportClient::Ptr proxy_client(openvpn_io::io_context &context, Parent &parent, const std::string &port,
    uint32_t sign_in, openvpn::SocketProtect *protect = nullptr, const char *password = "proxy-secret") {
    http::Options::Ptr options(new http::Options());
    options->set_proxy_server("127.0.0.1", port);
    options->auth_method = sign_in == PYXIS_PROXY_NONE ? http::None : sign_in == PYXIS_PROXY_DIGEST ? http::Digest : http::Any;
    options->allow_cleartext_auth = sign_in == PYXIS_PROXY_BASIC;
    if (sign_in) { options->username = "proxy-user"; options->password = password; }
    auto config = http::ClientConfig::new_obj();
    config->remote_list.reset(new openvpn::RemoteList("vpn.example.com", "443", openvpn::Protocol(openvpn::Protocol::TCPv4), "port"));
    config->remote_list->set_enable_cache(false);
    config->frame = openvpn::frame_init(true, 1500, 1500, true);
    config->stats = new openvpn::SessionStats();
    config->digest_factory.reset(new openvpn::CryptoDigestFactory<openvpn::SSLLib::CryptoAPI>());
    config->rng.reset(new openvpn::SSLLib::RandomAPI());
    config->http_proxy_options = options;
    config->socket_protect = protect;
    return static_cast<openvpn::TransportClientFactory &>(*config).new_transport_client_obj(context, &parent);
}
