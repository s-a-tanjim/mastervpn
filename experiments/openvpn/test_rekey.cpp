// Core's switch to a renewed key, as this build patches it: both ends run in
// memory on a simulated clock.
#include "adapter.cpp"
#include <algorithm>
#include <cstdio>
#include <cstdlib>

// The keys the client sent with in the case at hand, one entry per change.
static std::vector<unsigned> keys;
static void print_keys(const char *name) {
    std::printf("%s: key", name);
    for (unsigned key : keys) std::printf(" %u", key);
    std::puts("");
}

#define CHECK(expr) do { if (!(expr)) { print_keys("Failed"); std::fprintf(stderr, "Rekey check failed at line %d: %s\n", __LINE__, #expr); std::exit(1); } } while (false)

namespace {
using namespace openvpn;

struct Peer : ProtoContextCallbackInterface {
    ProtoContext proto;
    std::vector<BufferPtr> outgoing;
    bool control_lost = false; // On the way to the other end.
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
    // The server switches at once, as OpenVPN 2 does, so its next renewal drops
    // the key before that one.
    if (server) config->become_primary = Time::Duration::seconds(1);
    config->keepalive_ping = Time::Duration::seconds(5);
    config->keepalive_timeout = config->keepalive_timeout_early = Time::Duration::seconds(30);
    return config;
}

void deliver(Peer &from, Peer &to) {
    std::vector<BufferPtr> packets;
    packets.swap(from.outgoing);
    for (auto &packet : packets) {
        const auto type = to.proto.packet_type(*packet);
        if (type.is_control()) {
            if (!from.control_lost) to.proto.control_net_recv(type, std::move(packet));
        } else {
            // Otherwise it names a key this end no longer has.
            CHECK(type.is_data());
            to.proto.data_decrypt(type, *packet);
        }
    }
    to.proto.flush(true);
}

// Sends a packet from the client and returns the key it went with, which is
// never an older one than before. No case here gets to the ID after 7, which is 1.
unsigned send(Peer &client) {
    BufferPtr packet = BufferAllocatedRc::Create();
    (*client.proto.conf().frame)[Frame::READ_LINK_UDP].prepare(*packet);
    packet->write(reinterpret_cast<const unsigned char *>("synthetic"), 9);
    client.proto.data_encrypt(*packet);
    CHECK(packet->size());
    const unsigned key = (*packet)[0] & 7;
    client.outgoing.push_back(std::move(packet));
    if (keys.empty() || keys.back() != key) keys.push_back(key);
    CHECK(std::is_sorted(keys.begin(), keys.end()));
    return key;
}

void run(Peer &client, Peer &server, Time &now, unsigned seconds) {
    for (unsigned step = 0; step < seconds * 10; ++step) {
        for (Peer *peer : {&client, &server})
            if (now >= peer->proto.next_housekeeping()) peer->proto.housekeeping();
        if (step % 10 == 0 && client.proto.data_channel_ready()) send(client);
        deliver(client, server);
        deliver(server, client);
        CHECK(!client.proto.invalidated() && !server.proto.invalidated());
        now += Time::Duration::binary_ms(100);
    }
}

// The server asks for the next key, and the client's answer is lost.
void request_renewal(Peer &client, Peer &server) {
    server.proto.renegotiate();
    server.proto.flush(true);
    CHECK(server.outgoing.size() == 1);
    deliver(server, client);
    client.outgoing.clear();
}

// Core's server cannot finish a renewal of its own; the client's gives both
// ends the same ready key.
void renew(Peer &client, Peer &server, Time &now) {
    client.proto.renegotiate();
    client.proto.flush(true);
    run(client, server, now, 10);
}
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    InitProcess::Init process;
    Time now;
    // Each case starts with key 0 in use and key 1 ready for 10 seconds.
    const auto check = [&](const char *name, auto steps) {
        keys.clear();
        Peer client(configuration(argv[1], false, now)), server(configuration(argv[1], true, now));
        server.proto.start();
        client.proto.start();
        client.proto.flush(true);
        run(client, server, now, 5);
        CHECK(client.proto.data_channel_ready() && server.proto.data_channel_ready() && send(client) == 0);
        renew(client, server, now);
        CHECK(send(client) == 0);
        steps(client, server);
        print_keys(name);
    };
    check("Left alone", [&](Peer &client, Peer &server) {
        // The switch waits for Core's own delay.
        run(client, server, now, 45);
        CHECK(send(client) == 0);
        run(client, server, now, 10);
        CHECK(send(client) == 1);
    });
    check("Server renews long after a switch", [&](Peer &client, Peer &server) {
        run(client, server, now, 50 * 60);
        CHECK(send(client) == 1);
        // Core still holds the retired key 0, which the server drops here.
        request_renewal(client, server);
        CHECK(send(client) == 1);
        run(client, server, now, 5);
        request_renewal(client, server);
        CHECK(send(client) == 1);
        run(client, server, now, 5);
    });
    check("Server renews faster than the switch", [&](Peer &client, Peer &server) {
        // Each request takes an ID, so the ready keys are 1, 3, 5 and 7.
        for (unsigned key : {1, 3, 5}) {
            request_renewal(client, server);
            CHECK(send(client) == key);
            renew(client, server, now);
            CHECK(send(client) == key);
        }
        request_renewal(client, server);
        CHECK(send(client) == 7);
    });
    check("Renewals never finish", [&](Peer &client, Peer &server) {
        client.control_lost = server.control_lost = true;
        // Key 1 was ready before the first, and nothing is after it.
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            server.control_lost = false;
            request_renewal(client, server);
            server.control_lost = true;
            CHECK(send(client) == 1);
            // Past the hand-window, when the client tries again itself.
            run(client, server, now, 70);
            CHECK(send(client) == 1);
        }
    });
    std::puts("OpenVPN rekeying: the newest ready key is used and never an older one.");
}
