#include "adapter.h"
#ifdef _WIN32
// Core's Windows TUN headers are compiled in even with an external TUN factory
// and name Log::Context. logthread.hpp would define it but also route
// free-text logging, so only the class is included; it is never installed.
namespace openvpn::ClientAPI { struct LogReceiver; }
#define OPENVPN_LOG_CLASS openvpn::ClientAPI::LogReceiver
#include <openvpn/log/logthread_class.hpp>
#endif
// Disable free-text logging before all Core headers, including external transport.
#define OPENVPN_LOG(...) do {} while (false)
#define OPENVPN_LOG_NTNL(...) do {} while (false)
#define OPENVPN_LOG_STRING(...) do {} while (false)
// Follow the upstream embedding example: one translation unit keeps logging
// macros and conditional class definitions consistent throughout Core.
#include <client/ovpncli.cpp>
#include "core_overlays.hpp"
#include <openvpn/common/options.hpp>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#ifdef PYXIS_OVPN_TEST_TRANSPORT
#include "test_transport.hpp"
#endif
#include <atomic>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include "tun_negotiation.hpp"
#include "auth_exchange.hpp"
#include "sign_in.hpp"
#include "remote_selection.hpp"
#include "transport_gate.hpp"
#include "failure.hpp"
#include "push_policy.hpp"
#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
#include "wintun_client.hpp"
#endif
#ifdef PYXIS_OVPN_TEST_TRANSPORT
#include "test_tun_fixture.hpp"
#include "test_transport_socket.hpp"
#endif

namespace {
namespace api = openvpn::ClientAPI;
constexpr size_t profile_limit = 256 * 1024;
void initialize() {
    // Core's static helpers also require process initialization (not just clients).
    static api::OpenVPNClientHelper process;
}
bool valid_buffer(const uint8_t *data, size_t size, size_t limit) {
    return size <= limit && (size == 0 || (data && !std::memchr(data, 0, size)));
}
std::string copy(const uint8_t *data, size_t size) {
    return size ? std::string(reinterpret_cast<const char *>(data), size) : std::string();
}
struct Wipe {
    std::string &text;
    ~Wipe() { if (!text.empty()) OPENSSL_cleanse(text.data(), text.size()); }
};
bool aead_cipher(const std::string &name) {
    return name == "AES-128-GCM" || name == "AES-256-GCM" || name == "CHACHA20-POLY1305";
}
// Accepted only because Rust admitted the profile with the user's per-profile
// legacy consent. 64-bit block ciphers, MD5 and `none` never reach Core.
bool legacy_cipher(const std::string &name) {
    return name == "AES-128-CBC" || name == "AES-192-CBC" || name == "AES-256-CBC";
}
bool allowed_cipher(const std::string &name, bool &legacy) {
    if (legacy_cipher(name)) legacy = true;
    return aead_cipher(name) || legacy_cipher(name);
}
// Canonical decimal only, as the Rust importer stores it.
bool decimal(const std::string &text, unsigned low, unsigned high) {
    if (text.empty() || text.size() > 5 || text[0] == '0') return false;
    unsigned value = 0;
    for (const char ch : text) {
        if (ch < '0' || ch > '9') return false;
        value = value * 10 + static_cast<unsigned>(ch - '0');
    }
    return value >= low && value <= high;
}
// Use upstream tokenization so quoting, inline blocks, and escaped options have
// the same meaning at the policy gate and in the engine. Never merge file paths.
// `legacy` reports a profile-selected AES-CBC or SHA1 data channel.
struct Tuning {
    int connect_timeout = 30; // One attempt's budget, in seconds; see pyxis_ovpn_create.
    bool own_silence = false;
};
bool allowed_profile(const std::string &text, bool &password_only, bool &legacy, Tuning &tuning, RemoteSelection &selection) {
    openvpn::OptionList options;
    openvpn::OptionList::Limits limits("Profile too large", profile_limit * 4, 64, 16, 16384, 64);
    options.parse_from_config(text, &limits);
    std::set<std::string> seen;
    size_t remotes = 0;
    const std::set<std::string> allowed = {"client", "dev", "proto", "remote", "nobind",
        "persist-key", "persist-tun", "auth-user-pass", "remote-cert-tls", "remote-cert-eku", "verify-x509-name", "static-challenge",
        "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify", "key-direction", "cipher", "data-ciphers",
        "auth", "tls-version-min", "tun-mtu", "mssfix", "comp-lzo", "compress",
        "reneg-sec", "ping-restart", "server-poll-timeout", "push-peer-info"};
    const std::set<std::string> inline_only = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify"};
    for (const auto &option : options) {
        const auto &name = option.ref(0);
        if (!allowed.count(name)) return false;
        if (name != "remote" && !seen.insert(name).second) return false;
        if (inline_only.count(name)) {
            if (!option.meta() || option.size() != 2 || !option.is_multiline()) return false;
        } else if (option.meta()) return false;
        if (name == "remote") {
            if (++remotes > 8 || option.size() < 2 || option.size() > 4) return false;
        }
        if (name == "dev" && (option.size() != 2 || option.ref(1) != "tun")) return false;
        if (name == "auth-user-pass" && option.size() != 1) return false;
        if (name == "cipher" && (option.size() != 2 || !allowed_cipher(option.ref(1), legacy))) return false;
        if (name == "data-ciphers") {
            if (option.size() != 2 || option.ref(1).empty()) return false;
            size_t start = 0;
            for (size_t count = 1; ; ++count) {
                const auto end = option.ref(1).find(':', start);
                if (count > 6 || !allowed_cipher(option.ref(1).substr(start, end - start), legacy)) return false;
                if (end == std::string::npos) break;
                start = end + 1;
            }
        }
        if (name == "auth") {
            if (option.size() != 2) return false;
            const auto &digest = option.ref(1);
            if (digest == "SHA1") legacy = true;
            else if (digest != "SHA256" && digest != "SHA384" && digest != "SHA512") return false;
        }
        // Same windows as the Rust importer: 1280 keeps an IPv6 tunnel possible,
        // 576 is Core's mssfix floor, and Core's no-value and `0` forms are refused.
        if (name == "tun-mtu" && (option.size() != 2 || !decimal(option.ref(1), 1280, 1500))) return false;
        if (name == "mssfix" && (option.size() < 2 || option.size() > 3 || !decimal(option.ref(1), 576, 1500)
            || (option.size() == 3 && option.ref(2) != "mtu" && option.ref(2) != "fixed"))) return false;
        // Core's framing without a compressor; it drops a frame that claims one.
        if (name == "comp-lzo" && (option.size() != 2 || option.ref(1) != "no")) return false;
        if (name == "compress" && option.size() != 1
            && (option.size() != 2 || (option.ref(1) != "stub" && option.ref(1) != "stub-v2"))) return false;
        // Core drops a key at twice this age, so none lives longer than a day.
        if (name == "reneg-sec" && (option.size() != 2 || !decimal(option.ref(1), 300, 43200))) return false;
        if (name == "ping-restart") {
            if (option.size() != 2 || !decimal(option.ref(1), 20, 600)) return false;
            tuning.own_silence = true;
        }
        if (name == "server-poll-timeout") {
            if (option.size() != 2 || !decimal(option.ref(1), 5, 120)) return false;
            tuning.connect_timeout = std::stoi(option.ref(1));
        }
        if (name == "push-peer-info" && option.size() != 1) return false;
        if (name == "remote-cert-tls" && (option.size() != 2 || option.ref(1) != "server")) return false;
        if (name == "remote-cert-eku" && (option.size() != 2
            || (option.ref(1) != "TLS Web Server Authentication" && option.ref(1) != "1.3.6.1.5.5.7.3.1"))) return false;
        // Core reads at most 256 bytes; its three comparison modes only.
        if (name == "verify-x509-name" && (option.size() < 2 || option.size() > 3
            || option.ref(1).empty() || option.ref(1).size() > 256
            || (option.size() == 3 && option.ref(2) != "subject" && option.ref(2) != "name"
                && option.ref(2) != "name-prefix"))) return false;
        if (name == "static-challenge" && (option.size() != 3
            || !AuthExchange::safe_text(option.ref(1), PYXIS_AUTH_MAX_PROMPT)
            || (option.ref(2) != "0" && option.ref(2) != "1"))) return false;
    }
    password_only = seen.count("auth-user-pass") && !seen.count("cert") && !seen.count("key");
    if (!(remotes && seen.count("client") && seen.count("dev") && seen.count("ca")
        && (seen.count("remote-cert-tls") || seen.count("remote-cert-eku")) && (password_only || (seen.count("cert") && seen.count("key"))))) return false;
    if (seen.count("comp-lzo") && seen.count("compress")) return false;
    if (seen.count("tls-auth") + seen.count("tls-crypt") + seen.count("tls-crypt-v2") > 1) return false;
    options.update_map();
    return selection.load(options);
}
uint64_t counter(long long value) { return value < 0 ? 0 : static_cast<uint64_t>(value); }
}

struct pyxis_ovpn : NegotiatingClient {
    std::atomic<bool> cancelled{false};
    std::atomic<bool> run_ready{false};
    std::atomic<bool> ever_ready{false};
    std::thread worker;
    std::mutex mutex;
    pyxis_snapshot snapshot{};
    AuthExchange auth;
    SignIn sign_in;
    bool web_sign_in = false;
    RemoteSelection remotes;
    unsigned char profile_digest[SHA256_DIGEST_LENGTH]{};
    bool requires_password = false;
    bool credentials_ready = false;
    uint64_t auth_joined_generation = 0;
#ifdef PYXIS_OVPN_TEST_TRANSPORT
    uint32_t test_tun = 0;
    uint32_t test_auth = 0;
    bool test_socket = false;
    // Stands in for the network when set.
    std::function<openvpn::TransportClientFactory *(const openvpn::ExternalTransport::Config &)> test_server;
    TransportGate<FixtureTransportSocket> transport;
#else
    TransportGate<> transport;
#endif

    void note_locked(uint32_t event) {
        snapshot.event = event;
        if (snapshot.event_count != std::numeric_limits<uint64_t>::max()) ++snapshot.event_count;
    }
    char reason[PYXIS_FAILURE_REASON_SIZE]{};
    bool waiting_for_proxy = false;
    std::string failed_event; // Its cause can be finer than its name alone gives.
    // Keeps the label of the cause that set the failure: letters, digits and
    // a few separators only, so no engine or server text can pass through.
    void fail_locked(uint32_t cause, const std::string &label) {
        if (cancelled.load() || !cause) return;
        if (pyxis::failure_priority(cause) > pyxis::failure_priority(snapshot.failure)) {
            snapshot.failure = cause;
            size_t length = 0;
            for (const unsigned char ch : label) {
                const bool safe = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
                    || ch == ' ' || ch == '_' || ch == '-' || ch == ':' || ch == '!' || ch == '(' || ch == ')';
                if (!safe || length + 1 == sizeof(reason)) break;
                reason[length++] = static_cast<char>(ch);
            }
            reason[length] = '\0';
        }
        snapshot.connected = 0;
    }
    void finish_status(const api::Status &status) {
        std::lock_guard<std::mutex> lock(mutex);
        if (status.error) {
            const auto cause = pyxis::failure_label(status.status);
            if (cause && !(snapshot.failure && status.status == failed_event)) fail_locked(cause, status.status);
            else if (!snapshot.failure && auth.state() != PYXIS_AUTH_DYNAMIC && auth.state() != PYXIS_AUTH_WAITING)
                fail_locked(PYXIS_FAILURE_ENGINE, status.status.empty() ? "ENGINE_ERROR" : status.status);
        }
        // An interrupted deferred authentication exchange cannot be treated as
        // an ordinary timeout and replayed by this host's retry policy.
        if (auth.state() == PYXIS_AUTH_WAITING) fail_locked(PYXIS_FAILURE_SIGN_IN_ENDED, "AUTH_PENDING interrupted");
    }
    void note(uint32_t event) {
        std::lock_guard<std::mutex> lock(mutex);
        if (event == PYXIS_EVENT_TRANSPORT_DENIED) fail_locked(PYXIS_FAILURE_POLICY, "transport denied by host");
        else if (event == PYXIS_EVENT_TUN_DENIED) fail_locked(PYXIS_FAILURE_POLICY, "tunnel settings denied by host");
        else if (event == PYXIS_EVENT_ENGINE_ERROR) fail_locked(PYXIS_FAILURE_ENGINE, "ENGINE_ERROR");
        note_locked(event);
    }
    void sample() {
        if (!ever_ready.load()) return;
        const auto tun = tun_stats();
        const auto transport = transport_stats();
        std::lock_guard<std::mutex> lock(mutex);
        snapshot.tun_bytes_in = counter(tun.bytesIn);
        snapshot.tun_bytes_out = counter(tun.bytesOut);
        snapshot.transport_bytes_in = counter(transport.bytesIn);
        snapshot.transport_bytes_out = counter(transport.bytesOut);
        snapshot.stats_available = tun.bytesIn >= 0 && tun.bytesOut >= 0
            && transport.bytesIn >= 0 && transport.bytesOut >= 0;
    }
    void connect_run() override {
        // Core enables cross-thread stop/stats immediately before this hook.
        // Check intent after publishing readiness so startup cannot lose cancel.
        ever_ready.store(true);
        run_ready.store(true);
        struct Reset {
            std::atomic<bool> &ready;
            ~Reset() { ready.store(false); }
        } reset{run_ready};
        if (cancelled.load()) stop();
        api::OpenVPNClient::connect_run();
    }
    // connect() hands these to Core's HTTP transport.
    void use_proxy(openvpn::HTTPProxyTransport::Options::Ptr options) {
        state->http_proxy_options = std::move(options);
    }
    void wipe_proxy() {
        if (state && state->http_proxy_options) Wipe password{state->http_proxy_options->password};
    }
    void cancel() {
        cancelled.store(true);
        { std::lock_guard<std::mutex> lock(mutex); auth.cancel(); sign_in.clear(); snapshot.connected = 0; }
        cancel_offer();
        transport.cancel();
        if (run_ready.load()) stop();
    }
    // The server let the attempt go on: nothing waits for a sign-in any more.
    bool tun_builder_new() override {
        { std::lock_guard<std::mutex> lock(mutex); auth.finish(); sign_in.clear(); }
        return NegotiatingClient::tun_builder_new();
    }
    void event(const api::Event &event) override {
        std::lock_guard<std::mutex> lock(mutex);
        uint32_t kind = PYXIS_EVENT_PROGRESS;
        if (event.name == "WAIT_PROXY") waiting_for_proxy = true;
        else if (event.name == "WAIT") waiting_for_proxy = false;
        const bool signing_in = auth.state() == PYXIS_AUTH_WAITING;
        std::string refused;
        if (event.name == "CLIENT_HALT") refused.swap(pyxis::refused_push);
        const auto cause = signing_in && event.name == "CONNECTION_TIMEOUT" ? PYXIS_FAILURE_SIGN_IN_TIMEOUT
            : pyxis::failure_event(event.name, event.info, refused, waiting_for_proxy);
        if (cause) failed_event = event.name;
        // Core's event names are fixed labels. Its texts can be the server's.
        const auto label = refused.empty() ? event.name : event.name + " (server push refused: " + refused + ")";
        fail_locked(cause, label);
        if (event.name == "AUTH_FAILED") {
            kind = PYXIS_EVENT_AUTH_FAILED;
            auth.failed();
            sign_in.clear();
        } else if (event.name == "DYNAMIC_CHALLENGE") {
            kind = auth.set_dynamic(event.info) ? PYXIS_EVENT_AUTH_REQUIRED : PYXIS_EVENT_ENGINE_ERROR;
        } else if (event.name == "AUTH_PENDING") {
            kind = PYXIS_EVENT_AUTH_REQUIRED;
            auth.waiting();
            if (web_sign_in) sign_in.begin(event.info);
        } else if (event.name == "INFO" && signing_in) sign_in.request(event.info);
        else if (cause || event.error || event.fatal) {
            kind = PYXIS_EVENT_ENGINE_ERROR;
            if (!cause) fail_locked(PYXIS_FAILURE_ENGINE, label);
        }
        // Core connects again by itself when a connection ends without a cause.
        // That would repeat a sign-in the server left unanswered, as often as it
        // likes; the host's retries are few and spaced.
        if (state && state->creds) {
            if (event.name == "CONNECTED") state->creds->password_accepted();
            else if (event.name == "RECONNECTING" && state->creds->password_unanswered()) {
                fail_locked(signing_in ? PYXIS_FAILURE_SIGN_IN_ENDED : PYXIS_FAILURE_TRANSPORT, "RECONNECTING after an unanswered sign-in");
                stop();
            }
        }
        if (kind == PYXIS_EVENT_ENGINE_ERROR && auth.state() == PYXIS_AUTH_INVALID)
            fail_locked(PYXIS_FAILURE_UNSUPPORTED, "invalid challenge (" + label + ")");
        if (event.error || event.fatal || event.name == "DISCONNECTED" || event.name == "RECONNECTING"
            || event.name == "CONNECTING" || event.name == "PAUSE" || event.name == "RESUME"
            || kind == PYXIS_EVENT_AUTH_REQUIRED || kind == PYXIS_EVENT_AUTH_FAILED) snapshot.connected = 0;
        else if (event.name == "CONNECTED" && !cancelled.load() && !snapshot.failure && snapshot.phase == PYXIS_RUNNING && !snapshot.connected) {
            if (snapshot.connection_generation == std::numeric_limits<uint64_t>::max()) { kind = PYXIS_EVENT_ENGINE_ERROR; fail_locked(PYXIS_FAILURE_ENGINE, "connection generation overflow"); }
            else { ++snapshot.connection_generation; snapshot.connected = 1; }
        }
        note_locked(kind);
    }
    void log(const api::LogInfo &) override {} // Engine text may contain credentials or identifiers.
    void acc_event(const api::AppCustomControlMessageEvent &) override {}
    bool pause_on_connection_timeout() override { return false; }
    bool remote_override_enabled() override { return remotes.pinned(); }
    void remote_override(api::RemoteOverride &out) override {
        if (cancelled.load()) { out = {}; out.error = "Transport selection cancelled"; }
        else out = remotes.get();
    }
    bool socket_protect(openvpn_io::detail::socket_type socket, std::string remote, bool ipv6) override {
        if (!cancelled.load() && remotes.pinned() && transport.protect(socket, remotes.target(), remote, ipv6)
            && !cancelled.load()) return true;
        note(PYXIS_EVENT_TRANSPORT_DENIED);
        return false;
    }
#ifdef PYXIS_OVPN_TEST_TRANSPORT
    bool test_auth_credentials(uint32_t fixture) {
        if (!state || !state->creds) return false;
        auto password = state->creds->get_password(); Wipe wipe{password};
        return state->creds->get_username() == "test"
            && password == (fixture == 1 ? "CRV1::test-state::123456" : "CRV1::test-state::");
    }
    openvpn::TransportClientFactory *new_transport_factory(const openvpn::ExternalTransport::Config &config) override {
        if (test_server) return test_server(config);
        std::function<void()> negotiate;
        if (test_tun) negotiate = [this] {
            configure_test_tun(*this, test_tun_source(test_tun));
            openvpn::ScopedFD fd(tun_builder_establish());
            if (!fd.defined()) throw std::runtime_error("Test TUN proposal refused");
            // Ownership-only fixture. It never performs packet I/O or reports connected.
            tun_builder_teardown(true);
        };
        if (test_auth) negotiate = [this] {
            api::Event fixture;
            fixture.name = test_auth == 4 ? "AUTH_PENDING" : test_auth == 5 ? "AUTH_FAILED" : "DYNAMIC_CHALLENGE";
            fixture.info = test_auth == 2 ? "CRV1::test-state:dGVzdA==:Approve sign-in"
                : test_auth == 3 ? "CRV1:R,X:test-state:dGVzdA==:Invalid flags"
                : "CRV1:R,E:test-state:dGVzdA==:One-time code";
            event(fixture);
            if (test_auth == 4 || test_auth == 6) return; // Keep a pending event observable on a running reactor.
            throw std::runtime_error("Synthetic authentication exchange completed");
        };
        if (test_socket) negotiate = [this] {
            int pipe[2];
            if (::pipe2(pipe, O_CLOEXEC) < 0) throw std::runtime_error("Synthetic socket fixture unavailable");
            openvpn::ScopedFD reader(pipe[0]), writer(pipe[1]);
            const auto target = remotes.get();
            (void)socket_protect(reader(), target.ip, remotes.target().remote.family == 6);
            throw std::runtime_error("Synthetic socket exchange completed");
        };
        return new WaitingTransportFactory(config.protocol, std::move(negotiate));
    }
#endif
#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
    // Windows: Core moves packets through the host's approved Wintun session.
    openvpn::TunClientFactory *new_tun_factory(const openvpn::ExternalTun::Config &config, const openvpn::OptionList &) override {
        return new pyxis::WintunFactory(*this, config);
    }
#endif
    void external_pki_cert_request(api::ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(api::ExternalPKISignRequest &request) override { request.error = true; }
};

extern "C" uint32_t pyxis_ovpn_abi_version(void) { return 17; }
extern "C" int pyxis_ovpn_create(const uint8_t *profile, size_t length, uint32_t flags, pyxis_profile_info *info, pyxis_ovpn **out) {
    if (out) *out = nullptr;
    if (info) *info = {};
    if (!out || !info || !length || (flags & ~PYXIS_CREATE_WEB_SIGN_IN) || !valid_buffer(profile, length, profile_limit)) return PYXIS_INVALID_ARGUMENT;
    try {
        initialize();
        api::Config config;
        config.content = copy(profile, length);
        Wipe wipe{config.content};
        auto client = std::make_unique<pyxis_ovpn>();
        bool legacy = false;
        Tuning tuning;
        if (!allowed_profile(config.content, config.disableClientCert, legacy, tuning, client->remotes)) return PYXIS_UNSUPPORTED;
        // The profile's own silence limit holds against the server's.
        if (tuning.own_silence) config.content.insert(0, "pull-filter ignore ping-restart\n");
        // Core otherwise permits only AEAD data channels. This widens Core's
        // process-wide table for this session's ClientOptions; each connection
        // resets it, and server pushes stay limited to AEAD by PushPolicy.
        config.enableNonPreferredDCAlgorithms = legacy;
        // One attempt's budget: TCP/TLS to a distant server plus a delayed push
        // reply took over 5 s live. The host's bounded retries handle dead peers.
        config.connTimeout = tuning.connect_timeout;
        // Avoid Core's convenience-timer destruction after its io_context.
        config.clockTickMS = 0;
        config.googleDnsFallback = false;
        // OpenSSL's level 2 whatever the system's default: RSA and DH keys of
        // 2048 bits or more, no SHA1 signature, and no cipher suite with SHA1.
        config.tlsCertProfileOverride = "preferred";
        config.autologinSessions = false;
        config.retryOnAuthFailed = false;
        config.tunPersist = false;
#if defined(OPENVPN_PLATFORM_ANDROID)
        // Core would answer an excluded route with other routes than the server's.
        config.enableRouteEmulation = false;
#endif
        config.compressionMode = "no";
        if (flags & PYXIS_CREATE_WEB_SIGN_IN) {
            client->web_sign_in = true;
            config.ssoMethods = "webauth,openurl";
            config.info = true; // The page arrives in an INFO message.
        }
        const auto evaluated = client->eval_config(config);
        if (evaluated.error) return PYXIS_INVALID_PROFILE;
        if (evaluated.privateKeyPasswordRequired || (evaluated.externalPki && !config.disableClientCert)) return PYXIS_UNSUPPORTED;
        client->requires_password = !evaluated.autologin;
        if (!evaluated.staticChallenge.empty()
            && !client->auth.set_static(evaluated.staticChallenge, evaluated.staticChallengeEcho)) return PYXIS_UNSUPPORTED;
        if (!SHA256(profile, length, client->profile_digest)) return PYXIS_ENGINE_ERROR;
        info->requires_password = client->requires_password;
        info->static_challenge = !evaluated.staticChallenge.empty();
        info->challenge_echo = evaluated.staticChallengeEcho;
        *out = client.release();
        return PYXIS_OK;
    } catch (...) { return PYXIS_INVALID_PROFILE; }
}

extern "C" int pyxis_ovpn_credentials(pyxis_ovpn *client, const uint8_t *user, size_t user_size,
    const uint8_t *pass, size_t pass_size, const uint8_t *response, size_t response_size) {
    if (!client || !valid_buffer(user, user_size, 4096) || !valid_buffer(pass, pass_size, 4096)
        || !valid_buffer(response, response_size, 4096)) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->cancelled.load() || client->credentials_ready) return PYXIS_INVALID_STATE;
        if ((client->auth.state() == PYXIS_AUTH_STATIC) != (response_size != 0)) return PYXIS_INVALID_ARGUMENT;
        api::ProvideCreds creds;
        Wipe u{creds.username}, p{creds.password}, r{creds.response};
        creds.username = copy(user, user_size); creds.password = copy(pass, pass_size);
        creds.response = copy(response, response_size);
        if (client->provide_creds(creds).error) return PYXIS_ENGINE_ERROR;
        client->credentials_ready = true;
        client->auth.consume();
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}

extern "C" int pyxis_ovpn_transport_pin(pyxis_ovpn *client, const pyxis_transport_target *target) {
    if (!client || !target || !RemoteSelection::valid(*target)) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->cancelled.load() || client->remotes.pinned()) return PYXIS_INVALID_STATE;
        return client->remotes.pin(*target) ? PYXIS_OK : PYXIS_INVALID_PROFILE;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}

extern "C" int pyxis_ovpn_transport_pin_resolved(pyxis_ovpn *client, uint32_t remote_index,
    const pyxis_transport_target *target) {
    if (!client || !target || !RemoteSelection::valid(*target)) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->cancelled.load() || client->remotes.pinned()) return PYXIS_INVALID_STATE;
        return client->remotes.pin_resolved(remote_index, *target) ? PYXIS_OK : PYXIS_INVALID_PROFILE;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}

extern "C" int pyxis_ovpn_transport_pin_proxy(pyxis_ovpn *client, const pyxis_proxy *proxy) {
    if (!client || !proxy || !RemoteSelection::valid(proxy->target) || proxy->sign_in > PYXIS_PROXY_BASIC) return PYXIS_INVALID_ARGUMENT;
    const bool signs_in = proxy->sign_in != PYXIS_PROXY_NONE;
    if (signs_in != (proxy->username_length != 0) || signs_in != (proxy->password_length != 0)
        || !valid_buffer(proxy->username, proxy->username_length, 255)
        || !valid_buffer(proxy->password, proxy->password_length, 255)) return PYXIS_INVALID_ARGUMENT;
    try {
        auto username = copy(proxy->username, proxy->username_length); Wipe u{username};
        auto password = copy(proxy->password, proxy->password_length); Wipe p{password};
        // Both end up inside HTTP header lines.
        using openvpn::Unicode::is_valid_utf8;
        if (signs_in && (!is_valid_utf8(username, openvpn::Unicode::UTF8_NO_CTRL)
            || !is_valid_utf8(password, openvpn::Unicode::UTF8_NO_CTRL)
            || username.find_first_of(":\"\\") != std::string::npos)) return PYXIS_INVALID_ARGUMENT;
        namespace http = openvpn::HTTPProxyTransport;
        const auto &ip = proxy->target.remote;
        const auto address = ip.family == 4 ? openvpn::IP::Addr::from_ipv4(openvpn::IPv4::Addr::from_bytes_net(ip.bytes))
            : openvpn::IP::Addr::from_ipv6(openvpn::IPv6::Addr::from_byte_string(ip.bytes));
        http::Options::Ptr options(new http::Options());
        options->set_proxy_server(address.to_string(), std::to_string(proxy->target.port));
        options->auth_method = !signs_in ? http::None : proxy->sign_in == PYXIS_PROXY_DIGEST ? http::Digest : http::Any;
        options->allow_cleartext_auth = proxy->sign_in == PYXIS_PROXY_BASIC;
        options->username = username;
        options->password = password;
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->cancelled.load() || client->remotes.pinned()) return PYXIS_INVALID_STATE;
        if (!client->remotes.pin_proxy(proxy->remote_index, proxy->target)) return PYXIS_INVALID_PROFILE;
        client->use_proxy(std::move(options));
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}

extern "C" int pyxis_ovpn_start(pyxis_ovpn *client) {
    if (!client) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->snapshot.failure
            || (client->remotes.requires_pin() && !client->remotes.pinned())
            || ((client->requires_password || client->auth.state() == PYXIS_AUTH_STATIC) && !client->credentials_ready)) return PYXIS_INVALID_STATE;
        if (client->cancelled.load()) { client->snapshot.phase = PYXIS_CANCELLED; return PYXIS_OK; }
        client->worker = std::thread([client] {
            bool error = false;
            try {
                if (!client->cancelled.load()) {
                    auto result = client->connect();
                    Wipe wipe{result.message};
                    Wipe label{result.status};
                    error = result.error;
                    client->finish_status(result);
                }
                client->sample();
            } catch (...) {
                error = true;
                api::Status unknown; unknown.error = true;
                client->finish_status(unknown);
            }
            client->close_offer();
            client->transport.close();
            std::lock_guard<std::mutex> done(client->mutex);
            client->auth.finish();
            client->snapshot.connected = 0;
            client->snapshot.phase = client->cancelled.load() ? PYXIS_CANCELLED
                : (error || client->snapshot.failure) ? PYXIS_FAILED : PYXIS_FINISHED;
        });
        client->snapshot.phase = PYXIS_RUNNING;
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_cancel(pyxis_ovpn *client) {
    if (!client) return PYXIS_INVALID_ARGUMENT;
    try { client->cancel(); return PYXIS_OK; }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_snapshot(pyxis_ovpn *client, pyxis_snapshot *out) {
    if (out) *out = {};
    if (!client || !out) return PYXIS_INVALID_ARGUMENT;
    try {
        if (client->run_ready.load()) client->sample();
        std::lock_guard<std::mutex> lock(client->mutex);
        *out = client->snapshot;
        if (client->cancelled.load()) out->connected = 0;
        return PYXIS_OK;
    }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_failure_reason(pyxis_ovpn *client, char *out, size_t size) {
    if (out && size) out[0] = '\0';
    if (!client || !out || size < PYXIS_FAILURE_REASON_SIZE) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        std::memcpy(out, client->reason, sizeof(client->reason));
        return PYXIS_OK;
    }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_destroy(pyxis_ovpn *client) {
    if (!client) return PYXIS_OK;
    try {
        client->cancel();
        if (client->worker.joinable()) client->worker.join();
        client->wipe_proxy();
        delete client;
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}

extern "C" int pyxis_ovpn_auth_read(pyxis_ovpn *client, pyxis_auth_offer *out) {
    if (out) *out = {};
    if (!client || !out) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        *out = client->auth.read();
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_sign_in_read(pyxis_ovpn *client, pyxis_sign_in *out) {
    if (out) *out = {};
    if (!client || !out) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->auth.state() == PYXIS_AUTH_WAITING) *out = client->sign_in.read();
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_auth_reply(pyxis_ovpn *source, uint64_t generation, pyxis_ovpn *target,
    const uint8_t *response, size_t length) {
    if (!source || !target || source == target || !generation || !valid_buffer(response, length, 4096)) return PYXIS_INVALID_ARGUMENT;
    try {
        std::scoped_lock lock(source->mutex, target->mutex);
        if (!source->auth.pending(generation) || source->cancelled.load() || target->cancelled.load()
            || (source->snapshot.phase != PYXIS_FINISHED && source->snapshot.phase != PYXIS_FAILED)
            || source->auth_joined_generation != generation || source->worker.joinable()
            || source->snapshot.failure
            || target->snapshot.phase != PYXIS_READY || target->credentials_ready) return PYXIS_INVALID_STATE;
        if (CRYPTO_memcmp(source->profile_digest, target->profile_digest, SHA256_DIGEST_LENGTH) != 0
            || !source->remotes.same_selection(target->remotes)) return PYXIS_INVALID_PROFILE;
        if (source->auth.response_required() && !length) return PYXIS_INVALID_ARGUMENT;
        api::ProvideCreds creds;
        Wipe r{creds.response}, c{creds.dynamicChallengeCookie};
        creds.response = copy(response, length);
        creds.dynamicChallengeCookie = source->auth.private_cookie();
        if (target->provide_creds(creds).error) return PYXIS_ENGINE_ERROR;
        target->credentials_ready = true;
        target->auth.consume();
        source->auth.consume();
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}

extern "C" int pyxis_ovpn_auth_join(pyxis_ovpn *source, uint64_t generation) {
    if (!source || !generation) return PYXIS_INVALID_ARGUMENT;
    try {
        {
            std::lock_guard<std::mutex> lock(source->mutex);
            if (!source->auth.pending(generation) || source->cancelled.load() || source->snapshot.failure
                || (source->snapshot.phase != PYXIS_FINISHED && source->snapshot.phase != PYXIS_FAILED)) return PYXIS_INVALID_STATE;
        }
        // Never hold the callback mutex while joining. The terminal snapshot is
        // published at the end of the worker; running attempts are refused above.
        if (source->worker.joinable()) source->worker.join();
        std::lock_guard<std::mutex> lock(source->mutex);
        if (!source->auth.pending(generation) || source->cancelled.load() || source->snapshot.failure) return PYXIS_INVALID_STATE;
        source->auth_joined_generation = generation;
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}

extern "C" int pyxis_ovpn_tun_read(pyxis_ovpn *client, pyxis_tun_offer *out) {
    if (out) *out = {};
    if (!client || !out) return PYXIS_INVALID_ARGUMENT;
    try { *out = client->read_offer(); return PYXIS_OK; }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_transport_read(pyxis_ovpn *client, pyxis_transport_offer *out) {
    if (out) *out = {};
    if (!client || !out) return PYXIS_INVALID_ARGUMENT;
    try { *out = client->transport.read(); return PYXIS_OK; }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_transport_reject(pyxis_ovpn *client, uint64_t generation) {
    if (!client || !generation) return PYXIS_INVALID_ARGUMENT;
    try { return client->transport.reject(generation); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_transport_approve(pyxis_ovpn *client, uint64_t generation, uint32_t mark) {
    if (!client || !generation || !mark) return PYXIS_INVALID_ARGUMENT;
#if defined(_WIN32) || defined(__APPLE__) || defined(PYXIS_OVPN_PHONE)
    return PYXIS_UNSUPPORTED; // Windows and macOS bind an interface instead of a mark; phones protect the socket.
#else
    try { return client->transport.approve(generation, mark); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
#endif
}
extern "C" int pyxis_ovpn_transport_approve_interface(pyxis_ovpn *client, uint64_t generation, uint32_t interface_index) {
    if (!client || !generation || !interface_index) return PYXIS_INVALID_ARGUMENT;
#if (defined(_WIN32) || defined(__APPLE__)) && !defined(PYXIS_OVPN_PHONE)
    try { return client->transport.approve(generation, interface_index); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
#else
    return PYXIS_UNSUPPORTED;
#endif
}
extern "C" int pyxis_ovpn_tun_reject(pyxis_ovpn *client, uint64_t generation) {
    if (!client || !generation) return PYXIS_INVALID_ARGUMENT;
    try { return client->reject_offer(generation) ? PYXIS_OK : PYXIS_INVALID_STATE; }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" int pyxis_ovpn_tun_approve(pyxis_ovpn *client, uint64_t generation, int32_t fd) {
    if (!client || !generation || fd < 0) return PYXIS_INVALID_ARGUMENT;
#if defined(PYXIS_OVPN_PHONE)
    return PYXIS_UNSUPPORTED; // Phones lend packets, not the VPN.
#else
    try { return client->approve_offer(generation, fd); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
#endif
}
extern "C" int pyxis_ovpn_tun_approve_wintun(pyxis_ovpn *client, uint64_t generation, const pyxis_wintun_io *io) {
    if (!client || !generation || !io) return PYXIS_INVALID_ARGUMENT;
    try { return client->approve_wintun(generation, *io); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
#include "phone_api.hpp"
#ifdef PYXIS_OVPN_TEST_TRANSPORT
extern "C" PYXIS_OVPN_API int pyxis_ovpn_test_approve_pipe(pyxis_ovpn *client, uint64_t generation, int32_t fd) {
    if (!client || !generation || fd < 0) return PYXIS_INVALID_ARGUMENT;
    try { return client->approve_offer(generation, fd, true); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
}
// Exists only in the test library. Production callers cannot inject negotiation.
extern "C" PYXIS_OVPN_API int pyxis_ovpn_test_prepare_tun(pyxis_ovpn *client, uint32_t fixture) {
    if (!client || fixture < 1 || fixture > 2) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->test_auth || client->test_socket) return PYXIS_INVALID_STATE;
        client->test_tun = fixture;
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" PYXIS_OVPN_API int pyxis_ovpn_test_prepare_auth(pyxis_ovpn *client, uint32_t fixture) {
    if (!client || fixture < 1 || fixture > 6) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->test_tun || client->test_socket) return PYXIS_INVALID_STATE;
        client->test_auth = fixture;
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" PYXIS_OVPN_API int pyxis_ovpn_test_auth_credentials(pyxis_ovpn *client, uint32_t fixture) {
    if (!client || fixture < 1 || fixture > 2) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || !client->credentials_ready) return PYXIS_INVALID_STATE;
        return client->test_auth_credentials(fixture) ? PYXIS_OK : PYXIS_ENGINE_ERROR;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}
extern "C" PYXIS_OVPN_API int pyxis_ovpn_test_prepare_transport(pyxis_ovpn *client) {
    if (!client) return PYXIS_INVALID_ARGUMENT;
    try {
        std::lock_guard<std::mutex> lock(client->mutex);
        if (client->snapshot.phase != PYXIS_READY || client->cancelled.load() || client->test_tun || client->test_auth
            || client->test_socket || !client->remotes.pinned()) return PYXIS_INVALID_STATE;
        client->test_socket = true;
        client->transport.test_enable_pipe();
        return PYXIS_OK;
    } catch (...) { return PYXIS_ENGINE_ERROR; }
}
#endif
