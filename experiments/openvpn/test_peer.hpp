// One end of an OpenVPN session in memory, on a simulated clock, with Core's own
// test certificates. For the tests that include adapter.cpp.
#pragma once

namespace {
using namespace openvpn;

struct Peer : ProtoContextCallbackInterface {
    ProtoContext proto;
    std::vector<BufferPtr> outgoing;
    bool control_lost = false; // On the way to the other end.
    bool epoch_data = false;
    explicit Peer(const ProtoContext::ProtoConfig::Ptr &config) : proto(this, config, new SessionStats()) { proto.reset(); }
    void active(bool) override {}
    bool supports_epoch_data() override { return epoch_data; }
    void control_net_send(const Buffer &packet) override { outgoing.push_back(BufferAllocatedRc::Create(packet, 0)); }
    void control_recv(BufferPtr &&) override {}
    void client_auth(Buffer &buffer) override {
        ProtoContext::write_auth_string(std::string("user"), buffer);
        ProtoContext::write_auth_string(std::string("synthetic"), buffer);
    }
    void server_auth(const std::string &, const SafeString &, const std::string &, const AuthCert::Ptr &) override {}
};

ProtoContext::ProtoConfig::Ptr configuration(const std::string &certificates, bool server, Time &now) {
    const std::string name = server ? "server" : "client";
    Frame::Ptr frame = new Frame(Frame::Context(128, 378, 128, 0, 16, 0));
    StrongRandomAPI::Ptr random = new SSLLib::RandomAPI();
    SSLLib::SSLAPI::Config::Ptr ssl = new SSLLib::SSLAPI::Config();
    ssl->set_mode(Mode(server ? Mode::SERVER : Mode::CLIENT));
    ssl->set_frame(frame);
    ssl->set_rng(random);
    ssl->load_ca(read_text(certificates + "/ca.crt"), true);
    ssl->load_cert(read_text(certificates + "/" + name + ".crt"));
    ssl->load_private_key(read_text(certificates + "/" + name + ".key"));
    if (server) ssl->load_dh(read_text(certificates + "/dh.pem"));
    ssl->set_tls_version_min(TLSVersion::Type::V1_2);
    ProtoContext::ProtoConfig::Ptr config = new ProtoContext::ProtoConfig();
    config->ssl_factory = ssl->new_factory();
    CryptoAlgs::allow_default_dc_algs<SSLLib::CryptoAPI>(config->ssl_factory->libctx(), true, false);
    config->dc.set_factory(new CryptoDCSelect<SSLLib::CryptoAPI>(config->ssl_factory->libctx(), frame, new SessionStats(), random));
    config->tlsprf_factory.reset(new CryptoTLSPRFFactory<SSLLib::CryptoAPI>());
    config->frame = frame;
    config->now = &now;
    config->rng = random;
    config->prng = random;
    config->protocol = Protocol(Protocol::UDPv4);
    config->layer = Layer(Layer::OSI_LAYER_3);
    config->comp_ctx = CompressContext(CompressContext::NONE, false);
    config->dc.set_cipher(CryptoAlgs::lookup("AES-256-GCM"));
    config->dc.set_digest(CryptoAlgs::lookup("SHA256"));
    config->dc.set_key_derivation(CryptoAlgs::KeyDerivation::TLS_EKM);
    // Core's defaults for a profile without reneg-sec, hand-window or tran-window.
    config->handshake_window = config->become_primary = Time::Duration::seconds(60);
    config->tls_timeout = Time::Duration::seconds(1);
    config->renegotiate = Time::Duration::seconds(3600);
    config->expire = Time::Duration::seconds(7200);
    // The server switches at once, as OpenVPN 2 does, so its next renewal drops
    // the key before that one.
    if (server) config->become_primary = Time::Duration::seconds(1);
    config->keepalive_ping = Time::Duration::seconds(5);
    config->keepalive_timeout = config->keepalive_timeout_early = Time::Duration::seconds(30);
    return config;
}
}
