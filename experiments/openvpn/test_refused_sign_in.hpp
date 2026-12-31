#pragma once
// What Core does after a sign-in, from the server's message to the end of the
// attempt: the adapter runs its real connect(), and Core's own ClientConnect and
// Session decide whether another connection follows. Only the packets are made
// up: each connection signs in through Core's client_auth and then gets one
// decrypted control message. Include after test_push_policy.hpp.

struct SignInServer {
    // Runs on Core's reactor once per connection, after the sign-in. The number
    // counts the connections from 1.
    std::function<void(unsigned connection, openvpn::ClientProto::Session &)> answer;
    std::function<void(openvpn::ClientProto::Session &)> before_sign_in = [](auto &) {};
    unsigned connections = 0, passwords = 0, tokens = 0;
};

class SignInTransport final : public WaitingTransport {
    SignInServer &server;
    openvpn_io::io_context &context;
    openvpn::ClientProto::Session *session;
    bool stopped = false;
public:
    SignInTransport(SignInServer &server, openvpn_io::io_context &context, openvpn::TransportClientParent *parent, openvpn::Protocol protocol)
        : WaitingTransport(parent, protocol, context, {}), server(server), context(context), session(pyxis::ControlPolicyTest::of(parent)) {}
    void transport_start() override {
        openvpn_io::post(context, [self = openvpn::RCPtr<SignInTransport>(this)] {
            if (self->stopped) return;
            const openvpn::ClientProto::Session::Ptr session(self->session);
            auto &credentials = pyxis::ControlPolicyTest::credentials(*session);
            self->server.before_sign_in(*session);
            ++(credentials.session_id_defined() ? self->server.tokens : self->server.passwords);
            pyxis::ControlPolicyTest::authenticate(*session, &credentials);
            self->server.answer(++self->server.connections, *session);
        });
    }
    void stop() override { stopped = true; }
};
class SignInTransportFactory final : public openvpn::TransportClientFactory {
    SignInServer &server;
    openvpn::Protocol protocol;
public:
    SignInTransportFactory(SignInServer &server, openvpn::Protocol protocol) : server(server), protocol(protocol) {}
    openvpn::TransportClient::Ptr new_transport_client_obj(openvpn_io::io_context &context, openvpn::TransportClientParent *parent) override {
        return new SignInTransport(server, context, parent, protocol);
    }
};

// Runs one attempt to its end and returns why it ended. connect() returns only
// when Core's reactor has nothing left to run, so a finished attempt has no
// reconnect scheduled either; one that is still due shows as another connection.
static std::pair<uint32_t, std::string> sign_in_attempt(const std::string &profile, SignInServer &server) {
    pyxis_ovpn *client = nullptr;
    pyxis_profile_info info;
    CHECK(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(profile.data()), profile.size(), 0, &info, &client) == PYXIS_OK);
    client->test_server = [&server](const openvpn::ExternalTransport::Config &config) {
        return new SignInTransportFactory(server, config.protocol);
    };
    const uint8_t username[] = "test", password[] = "synthetic";
    CHECK(pyxis_ovpn_credentials(client, username, sizeof(username)-1, password, sizeof(password)-1, nullptr, 0) == PYXIS_OK);
    CHECK(pyxis_ovpn_start(client) == PYXIS_OK);
    pyxis_snapshot snapshot;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    do {
        CHECK(pyxis_ovpn_snapshot(client, &snapshot) == PYXIS_OK);
        if (snapshot.phase != PYXIS_RUNNING) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (std::chrono::steady_clock::now() < deadline);
    CHECK(snapshot.phase == PYXIS_FAILED && !snapshot.connected);
    char reason[PYXIS_FAILURE_REASON_SIZE];
    CHECK(pyxis_ovpn_failure_reason(client, reason, sizeof(reason)) == PYXIS_OK);
    CHECK(pyxis_ovpn_destroy(client) == PYXIS_OK);
    return {snapshot.failure, reason};
}

static void check_refused_sign_in(const char *fixture) {
    using openvpn::ClientProto::Session;
    using Test = pyxis::ControlPolicyTest;
    std::ifstream file(fixture);
    CHECK(file.good());
    const std::string profile{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};

    for (const char *refusal : {
        "AUTH_FAILED", "AUTH_FAILED,synthetic", "AUTH_FAILED,SESSION: synthetic",
        "AUTH_FAILED,TEMP", "AUTH_FAILED,TEMP:synthetic", "AUTH_FAILED,TEMP[backoff 1]:try later",
        "AUTH_FAILED,TEMP[backoff 1,advance no]:x", "AUTH_FAILED,TEMP[backoff 0,advance remote]"}) {
        SignInServer server;
        server.answer = [&](unsigned, Session &session) { Test::deliver(session, refusal); };
        const auto [failure, reason] = sign_in_attempt(profile, server);
        CHECK(failure == PYXIS_FAILURE_AUTHENTICATION && reason == "AUTH_FAILED");
        CHECK(server.connections == 1 && server.passwords == 1);
    }

    // A connection that ends with no answer to the password: Core would sign in
    // again, the adapter ends the attempt first.
    SignInServer silent;
    silent.answer = [](unsigned, Session &session) { Test::lose_connection(session); };
    const auto [lost, why] = sign_in_attempt(profile, silent);
    CHECK(lost == PYXIS_FAILURE_TRANSPORT && why == "RECONNECTING after an unanswered sign-in");
    CHECK(silent.connections == 1 && silent.passwords == 1);

    // The same while the server holds the attempt for a sign-in elsewhere, which
    // the host must not repeat either.
    SignInServer held;
    held.answer = [](unsigned, Session &session) {
        Test::deliver(session, "AUTH_PENDING,timeout 60");
        Test::lose_connection(session);
    };
    CHECK(sign_in_attempt(profile, held).first == PYXIS_FAILURE_SIGN_IN_ENDED);
    CHECK(held.connections == 1 && held.passwords == 1);

    // The exception: a refused session token is dropped and the password sent
    // once. A refusal of that is final.
    SignInServer expired;
    expired.before_sign_in = [&](Session &session) {
        if (!expired.connections) Test::credentials(session).set_session_id("test", "synthetic-token");
    };
    expired.answer = [](unsigned connection, Session &session) {
        Test::deliver(session, connection == 1 ? "AUTH_FAILED,SESSION: token expired" : "AUTH_FAILED,TEMP[backoff 1]:try later");
    };
    CHECK(sign_in_attempt(profile, expired).first == PYXIS_FAILURE_AUTHENTICATION);
    CHECK(expired.connections == 2 && expired.tokens == 1 && expired.passwords == 1);
    std::puts("OpenVPN refused sign-in: every refusal, temporary or not, ends the attempt after one password.");
}
