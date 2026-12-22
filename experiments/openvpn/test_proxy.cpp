// Core's HTTP proxy transport, as this build patches it, against hostile and
// ordinary proxies on a loopback socket. Needs no privileges: the adapter's
// socket approval is tested elsewhere, and its pin refuses loopback.
#include "adapter.cpp"
#include <cstdio>
#include <cstdlib>
#include <arpa/inet.h>
#include <poll.h>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "Proxy check failed at line %d: %s\n", __LINE__, #expr); std::exit(1); } } while (false)

namespace http = openvpn::HTTPProxyTransport;

// Answers each connection with the next reply and keeps what it was sent. It
// holds every connection open, so a client that waits for its end would hang.
class FakeProxy {
    openvpn::ScopedFD listener;
    std::vector<std::string> replies;
    std::vector<openvpn::ScopedFD> open;
    std::atomic<bool> stop{false};
    std::thread worker;
    static bool readable(int fd, int milliseconds) {
        pollfd item{fd, POLLIN, 0};
        return ::poll(&item, 1, milliseconds) > 0;
    }
    void serve() {
        for (size_t next = 0; !stop.load();) {
            if (!readable(listener(), 20)) continue;
            openvpn::ScopedFD peer(::accept(listener(), nullptr, nullptr));
            if (!peer.defined()) continue;
            std::string request;
            char data[1024];
            while (request.find("\r\n\r\n") == std::string::npos && readable(peer(), 2000)) {
                const auto size = ::read(peer(), data, sizeof(data));
                if (size <= 0) break;
                request.append(data, static_cast<size_t>(size));
            }
            requests.push_back(request);
            const auto &reply = replies[std::min(next++, replies.size() - 1)];
            if (reply.empty()) continue; // Closes at once.
            for (size_t sent = 0; sent < reply.size();) {
                const auto size = ::send(peer(), reply.data() + sent, reply.size() - sent, MSG_NOSIGNAL);
                if (size <= 0) break;
                sent += static_cast<size_t>(size);
            }
            open.push_back(std::move(peer));
        }
    }
public:
    std::vector<std::string> requests;
    std::string port;
    explicit FakeProxy(std::vector<std::string> answers) : listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)), replies(std::move(answers)) {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t size = sizeof(address);
        CHECK(listener.defined() && !::bind(listener(), reinterpret_cast<sockaddr *>(&address), size) && !::listen(listener(), 8));
        CHECK(!::getsockname(listener(), reinterpret_cast<sockaddr *>(&address), &size));
        port = std::to_string(ntohs(address.sin_port));
        worker = std::thread([this] { serve(); });
    }
    void finish() { stop.store(true); if (worker.joinable()) worker.join(); }
    ~FakeProxy() { finish(); }
};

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

struct Outcome {
    bool connected;
    uint32_t failure;
    std::string text, received;
    std::vector<std::string> requests;
};

static Outcome attempt(std::vector<std::string> replies, uint32_t sign_in, bool listening = true) {
    FakeProxy proxy(std::move(replies));
    if (!listening) proxy.finish();
    std::string port = proxy.port;
    if (!listening) port = "1"; // Nothing listens there.
    openvpn_io::io_context context;
    Parent parent(context);
    http::Options::Ptr options(new http::Options());
    options->set_proxy_server("127.0.0.1", port);
    options->auth_method = sign_in == MVP_PROXY_NONE ? http::None : sign_in == MVP_PROXY_DIGEST ? http::Digest : http::Any;
    options->allow_cleartext_auth = sign_in == MVP_PROXY_BASIC;
    if (sign_in) { options->username = "proxy-user"; options->password = "proxy-secret"; }
    auto config = http::ClientConfig::new_obj();
    config->remote_list.reset(new openvpn::RemoteList("vpn.example.com", "443", openvpn::Protocol(openvpn::Protocol::TCPv4), "port"));
    config->remote_list->set_enable_cache(false);
    config->frame = openvpn::frame_init(true, 1500, 1500, true);
    config->stats = new openvpn::SessionStats();
    config->digest_factory.reset(new openvpn::CryptoDigestFactory<openvpn::SSLLib::CryptoAPI>());
    config->rng.reset(new openvpn::SSLLib::RandomAPI());
    config->http_proxy_options = options;
    auto client = static_cast<openvpn::TransportClientFactory &>(*config).new_transport_client_obj(context, &parent);
    client->transport_start();
    context.run_for(std::chrono::seconds(5));
    CHECK(parent.connected || !parent.failure.empty()); // Never left waiting for the proxy to hang up.
    client->stop();
    proxy.finish();
    const auto cause = parent.connected ? 0
        : mastervpn::failure_event(openvpn::Error::name(parent.code), parent.failure, false);
    return {parent.connected, cause, parent.failure, parent.received, proxy.requests};
}

static size_t count(const std::string &text, const std::string &part) {
    size_t found = 0;
    for (auto at = text.find(part); at != std::string::npos; at = text.find(part, at + 1)) ++found;
    return found;
}

int main() {
    initialize();
    const std::string ok = std::string("HTTP/1.0 200 OK\r\n\r\n") + std::string("\0\3abc", 5);
    const std::string digest = "HTTP/1.1 407 Sign in\r\nProxy-Authenticate: Digest realm=\"lab\", nonce=\"n1\", qop=\"auth\", algorithm=MD5\r\nContent-Length: 4\r\n\r\nbody";
    const std::string basic = "HTTP/1.1 407 Sign in\r\nProxy-Authenticate: Basic realm=\"lab\"\r\n\r\n";
    const std::string both = "HTTP/1.1 407 Sign in\r\nProxy-Authenticate: Basic realm=\"lab\"\r\n"
        "Proxy-Authenticate: Digest realm=\"lab\", nonce=\"n1\", qop=\"auth\"\r\n\r\n";
    const std::string ntlm = "HTTP/1.1 407 Sign in\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n";
    const auto status = [](const std::string &line, const std::string &headers = "") { return "HTTP/1.1 " + line + "\r\n" + headers + "\r\n"; };

    auto result = attempt({ok}, MVP_PROXY_NONE);
    CHECK(result.connected && result.requests.size() == 1 && result.received == "abc");
    // The proxy gets the name to look up, and nothing about the user.
    CHECK(result.requests[0] == "CONNECT vpn.example.com:443 HTTP/1.0\r\nHost: vpn.example.com\r\n\r\n");

    result = attempt({digest, ok}, MVP_PROXY_DIGEST);
    CHECK(result.connected && result.requests.size() == 2 && !count(result.requests[0], "proxy-user"));
    CHECK(count(result.requests[1], "Proxy-Authorization: Digest username=\"proxy-user\"") == 1);
    CHECK(!count(result.requests[1], "proxy-secret"));

    // Credentials wait for the request; Digest is preferred where both are offered.
    result = attempt({basic, ok}, MVP_PROXY_BASIC);
    CHECK(result.connected && !count(result.requests[0], "Authorization") && count(result.requests[1], "Proxy-Authorization: Basic ") == 1);
    result = attempt({both, ok}, MVP_PROXY_BASIC);
    CHECK(result.connected && count(result.requests[1], "Digest username=") == 1 && !count(result.requests[1], "Basic"));

    // Without consent a proxy that offers only Basic learns nothing.
    for (const auto &[replies, sign_in] : std::vector<std::pair<std::vector<std::string>, uint32_t>>{
        {{basic, ok}, MVP_PROXY_DIGEST}, {{ntlm, ok}, MVP_PROXY_DIGEST}, {{ntlm, ok}, MVP_PROXY_BASIC},
        {{digest, ok}, MVP_PROXY_NONE}, {{status("407 Sign in"), ok}, MVP_PROXY_BASIC}}) {
        result = attempt(replies, sign_in);
        CHECK(!result.connected && result.failure == MVP_FAILURE_PROXY_AUTHENTICATION && result.requests.size() == 1);
        CHECK(!count(result.requests[0], "Authorization") && !count(result.text, "lab"));
    }
    // A proxy that keeps asking gets one answer.
    for (const auto &challenge : {digest, basic}) {
        result = attempt({challenge}, MVP_PROXY_BASIC);
        CHECK(result.failure == MVP_FAILURE_PROXY_AUTHENTICATION && result.requests.size() == 2);
    }
    // Redirects are not followed, and no answer is waited for past its header.
    for (const auto &reply : {status("302 Found", "Location: http://203.0.113.9:80/\r\n"), status("403 Forbidden"),
            status("400 Bad"), status("500 Secret-Sentinel"), std::string("SSH-2.0-sentinel\r\n\r\n"),
            status("200 OK").substr(0, 9) + std::string(70000, 'x'), status("403 No", "X: " + std::string(70000, 'x') + "\r\n")}) {
        result = attempt({reply}, MVP_PROXY_BASIC);
        CHECK(!result.connected && result.failure == MVP_FAILURE_PROXY_REFUSED && result.requests.size() == 1);
        CHECK(!count(result.text, "entinel") && !count(result.text, "203.0.113.9"));
    }
    std::string lines = "HTTP/1.1 403 No\r\n";
    for (int i = 0; i < 2000; ++i) lines += "A: b\r\n";
    CHECK(attempt({lines}, MVP_PROXY_NONE).failure == MVP_FAILURE_PROXY_REFUSED);
    CHECK(attempt({""}, MVP_PROXY_NONE).failure == MVP_FAILURE_PROXY_REFUSED); // Hangs up unasked.
    for (const char *line : {"502 Bad Gateway", "503 Unavailable", "504 Timeout", "404 Not Found"})
        CHECK(attempt({status(line)}, MVP_PROXY_NONE).failure == MVP_FAILURE_PEER_UNREACHABLE);
    CHECK(attempt({ok}, MVP_PROXY_NONE, false).failure == MVP_FAILURE_PROXY_UNREACHABLE);
    std::puts("OpenVPN HTTP proxy: sign-in, consent, bounded replies, refusals and failure causes passed.");
    return 0;
}
