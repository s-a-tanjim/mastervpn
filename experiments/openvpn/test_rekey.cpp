// Core's switch to a renewed key, as this build patches it: both ends run in
// memory on a simulated clock.
#include "adapter.cpp"
#include <cstdio>
#include <cstdlib>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "Rekey check failed at line %d: %s\n", __LINE__, #expr); std::exit(1); } } while (false)

namespace {
using namespace openvpn;

struct Peer : ProtoContextCallbackInterface {
    ProtoContext proto;
    std::vector<BufferPtr> outgoing;
    explicit Peer(const ProtoContext::ProtoConfig::Ptr &config) : proto(this, config, new SessionStats()) { proto.reset(); }
    void active(bool) override {}
    bool supports_epoch_data() override { return false; }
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
    config->keepalive_ping = Time::Duration::seconds(5);
    config->keepalive_timeout = config->keepalive_timeout_early = Time::Duration::seconds(30);
    return config;
}

void deliver(Peer &from, Peer &to) {
    std::vector<BufferPtr> packets;
    packets.swap(from.outgoing);
    for (auto &packet : packets) {
        const auto type = to.proto.packet_type(*packet);
        if (type.is_control()) to.proto.control_net_recv(type, std::move(packet));
        else if (type.is_data()) to.proto.data_decrypt(type, *packet);
    }
    to.proto.flush(true);
}

void run(Peer &client, Peer &server, Time &now, unsigned seconds) {
    for (unsigned step = 0; step < seconds * 10; ++step) {
        for (Peer *peer : {&client, &server})
            if (now >= peer->proto.next_housekeeping()) peer->proto.housekeeping();
        deliver(client, server);
        deliver(server, client);
        CHECK(!client.proto.invalidated() && !server.proto.invalidated());
        now += Time::Duration::binary_ms(100);
    }
}

// The key the client sends its next packet with.
unsigned sending_key(Peer &client) {
    BufferAllocated packet;
    (*client.proto.conf().frame)[Frame::READ_LINK_UDP].prepare(packet);
    packet.write(reinterpret_cast<const unsigned char *>("synthetic"), 9);
    client.proto.data_encrypt(packet);
    CHECK(packet.size());
    return packet[0] & 7;
}

// The server asks for the next key; the client gets only that request.
void request_renewal(Peer &client, Peer &server) {
    server.proto.renegotiate();
    server.proto.flush(true);
    CHECK(server.outgoing.size() == 1);
    deliver(server, client);
    client.outgoing.clear();
}
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    InitProcess::Init process;
    Time now;
    const auto connected = [&](auto check) {
        Peer client(configuration(argv[1], false, now)), server(configuration(argv[1], true, now));
        server.proto.start();
        client.proto.start();
        client.proto.flush(true);
        run(client, server, now, 5);
        CHECK(client.proto.data_channel_ready() && server.proto.data_channel_ready() && sending_key(client) == 0);
        // Core's server cannot finish a renewal of its own; the client's gives
        // both ends the same ready key.
        client.proto.renegotiate();
        client.proto.flush(true);
        run(client, server, now, 10);
        CHECK(sending_key(client) == 0);
        check(client, server);
    };
    // Left alone, the switch waits for Core's own delay.
    connected([&](Peer &client, Peer &server) {
        run(client, server, now, 45);
        CHECK(sending_key(client) == 0);
        run(client, server, now, 10);
        CHECK(sending_key(client) == 1);
    });
    connected([](Peer &client, Peer &server) {
        // The server is about to drop key 0.
        request_renewal(client, server);
        CHECK(sending_key(client) == 1);
        // Key 2 never got ready, so there is nothing to switch to.
        request_renewal(client, server);
        CHECK(sending_key(client) == 1);
    });
    std::puts("OpenVPN rekeying: a ready key is used before the next renewal replaces it.");
}
