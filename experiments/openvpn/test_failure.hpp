#pragma once

static void check_failure_projection() {
    using namespace openvpn::ClientEvent;
    auto send = [](pyxis_ovpn &client, Type type) {
        Base native(type);
        api::Event event; event.name = native.name();
        event.error = native.is_error(); event.fatal = native.is_fatal();
        event.info = "synthetic-sensitive-text: TRANSPORT_ERROR AUTH_FAILED";
        client.event(event);
    };
    auto read = [](pyxis_ovpn &client) {
        pyxis_snapshot snapshot{};
        CHECK(pyxis_ovpn_snapshot(&client, &snapshot) == PYXIS_OK);
        CHECK(!snapshot.reserved);
        return snapshot;
    };
    auto reason = [](pyxis_ovpn &client) {
        char text[PYXIS_FAILURE_REASON_SIZE];
        CHECK(pyxis_ovpn_failure_reason(&client, text, sizeof(text)) == PYXIS_OK);
        return std::string(text);
    };
    // Use pinned Core's event types, names and severity flags, not fabricated
    // handshakes or packet traffic. Each test starts with a fresh native owner.
    const std::pair<Type, uint32_t> cases[] = {
        {AUTH_FAILED, PYXIS_FAILURE_AUTHENTICATION}, {NEED_CREDS, PYXIS_FAILURE_AUTHENTICATION},
        {SESSION_EXPIRED, PYXIS_FAILURE_AUTHENTICATION}, {CERT_VERIFY_FAIL, PYXIS_FAILURE_CERTIFICATE},
        {SSL_CA_MD_TOO_WEAK, PYXIS_FAILURE_CERTIFICATE}, {SSL_CA_KEY_TOO_SMALL, PYXIS_FAILURE_CERTIFICATE},
        {TLS_ALERT_UNKNOWN_CA, PYXIS_FAILURE_CERTIFICATE}, {TLS_ALERT_CERTIFICATE_EXPIRED, PYXIS_FAILURE_CERTIFICATE},
        {TLS_ALERT_CERTIFICATE_REVOKED, PYXIS_FAILURE_CERTIFICATE}, {TLS_ALERT_BAD_CERTIFICATE, PYXIS_FAILURE_CERTIFICATE},
        {TLS_ALERT_UNSUPPORTED_CERTIFICATE, PYXIS_FAILURE_CERTIFICATE}, {EPKI_ERROR, PYXIS_FAILURE_CERTIFICATE},
        {UNSUPPORTED_FEATURE, PYXIS_FAILURE_UNSUPPORTED}, {TLS_VERSION_MIN, PYXIS_FAILURE_UNSUPPORTED},
        {TLS_ALERT_PROTOCOL_VERSION, PYXIS_FAILURE_UNSUPPORTED}, {COMPRESS_ERROR, PYXIS_FAILURE_UNSUPPORTED},
        {PROXY_NEED_CREDS, PYXIS_FAILURE_PROXY_AUTHENTICATION}, {PROXY_ERROR, PYXIS_FAILURE_PROXY_REFUSED},
        {TUN_ERROR, PYXIS_FAILURE_POLICY}, {TUN_SETUP_FAILED, PYXIS_FAILURE_POLICY}, {CLIENT_HALT, PYXIS_FAILURE_POLICY},
        {CONNECTION_TIMEOUT, PYXIS_FAILURE_PEER_UNREACHABLE}, {TRANSPORT_ERROR, PYXIS_FAILURE_TRANSPORT},
        {CLIENT_RESTART, PYXIS_FAILURE_TRANSPORT}, {CLIENT_SETUP, PYXIS_FAILURE_ENGINE},
        {TLS_ALERT_HANDSHAKE_FAILURE, PYXIS_FAILURE_ENGINE}, {TLS_ALERT_MISC, PYXIS_FAILURE_ENGINE},
    };
    for (const auto &[type, expected] : cases) {
        pyxis_ovpn client; client.snapshot.phase = PYXIS_RUNNING;
        send(client, CONNECTED);
        CHECK(read(client).connected);
        CHECK(reason(client).empty());
        send(client, type);
        CHECK(read(client).failure == expected && !read(client).connected);
        // The label is Core's fixed event name; the event's info text never passes.
        CHECK(reason(client) == Base(type).name());
        send(client, INFO); send(client, DISCONNECTED); send(client, CONNECTED);
        CHECK(read(client).failure == expected && !read(client).connected);
        CHECK(read(client).connection_generation == 1);
        client.cancel();
        CHECK(read(client).failure == expected && !read(client).connected);
    }
    pyxis_ovpn promoted; promoted.snapshot.phase = PYXIS_RUNNING;
    send(promoted, TRANSPORT_ERROR);
    send(promoted, AUTH_FAILED);
    send(promoted, CLIENT_SETUP);
    send(promoted, CONNECTION_TIMEOUT);
    send(promoted, CERT_VERIFY_FAIL);
    CHECK(read(promoted).failure == PYXIS_FAILURE_AUTHENTICATION && reason(promoted) == "AUTH_FAILED");
    // Returning an unclassified generic error must not obscure an earlier cause.
    api::Status status; status.error = true; status.message = "AUTH_FAILED: synthetic-secret";
    promoted.finish_status(status);
    CHECK(read(promoted).failure == PYXIS_FAILURE_AUTHENTICATION);
    pyxis_ovpn unknown; unknown.snapshot.phase = PYXIS_RUNNING;
    unknown.finish_status(status);
    CHECK(read(unknown).failure == PYXIS_FAILURE_ENGINE && reason(unknown) == "ENGINE_ERROR");
    send(unknown, TRANSPORT_ERROR);
    CHECK(read(unknown).failure == PYXIS_FAILURE_ENGINE);
    for (const auto &[label, expected] : {
        std::pair{"TLS_ALERT_CERTIFICATE_REQUIRED", PYXIS_FAILURE_CERTIFICATE},
        std::pair{"NETWORK_EOF_ERROR", PYXIS_FAILURE_TRANSPORT},
        std::pair{"HANDSHAKE_TIMEOUT", PYXIS_FAILURE_PEER_UNREACHABLE},
        std::pair{"UNUSED_OPTIONS", PYXIS_FAILURE_UNSUPPORTED},
        std::pair{"AUTH_FAILED extra", PYXIS_FAILURE_ENGINE},
        std::pair{"", PYXIS_FAILURE_ENGINE}}) {
        pyxis_ovpn client; client.snapshot.phase = PYXIS_RUNNING;
        status.status = label; client.finish_status(status);
        CHECK(read(client).failure == expected);
    }
    // A push this host refused names the refused option, and unexpected
    // characters end the label. A server's own halt is only that, whatever it
    // says: its words are neither shown nor a reason to reconnect.
    for (const auto &[refused, info, label, expected] : {
        std::tuple{"dhcp-option DOMAIN", "", "CLIENT_HALT (server push refused: dhcp-option DOMAIN)", PYXIS_FAILURE_POLICY},
        std::tuple{"up/tmp\nsecret", "", "CLIENT_HALT (server push refused: up", PYXIS_FAILURE_POLICY},
        std::tuple{"unsupported PUSH_UPDATE", "", "CLIENT_HALT (server push refused: unsupported PUSH_UPDATE)", PYXIS_FAILURE_SETTINGS_CHANGED},
        std::tuple{"", "synthetic-sensitive server halt text", "CLIENT_HALT", PYXIS_FAILURE_POLICY},
        std::tuple{"", "unsupported PUSH_UPDATE", "CLIENT_HALT", PYXIS_FAILURE_POLICY},
        std::tuple{"", "Pyxis rejected server push: dhcp-option DOMAIN", "CLIENT_HALT", PYXIS_FAILURE_POLICY},
        std::tuple{"", "Pyxis rejected server push: unsupported PUSH_UPDATE", "CLIENT_HALT", PYXIS_FAILURE_POLICY}}) {
        pyxis_ovpn client; client.snapshot.phase = PYXIS_RUNNING;
        pyxis::refused_push = refused;
        api::Event event; event.name = "CLIENT_HALT"; event.error = event.fatal = true; event.info = info;
        client.event(event);
        // Core's closing status repeats the event's name and must not blur the cause.
        api::Status closing; closing.error = true; closing.status = event.name; closing.message = info;
        client.finish_status(closing);
        CHECK(read(client).failure == static_cast<uint32_t>(expected) && reason(client) == label);
        CHECK(pyxis::refused_push.empty());
    }
    // Causes told apart by this build's own fixed texts.
    for (const auto &[name, info, expected] : {
        std::tuple{"PROXY_ERROR", "Pyxis proxy unreachable", PYXIS_FAILURE_PROXY_UNREACHABLE},
        std::tuple{"PROXY_ERROR", "Pyxis proxy could not reach the server", PYXIS_FAILURE_PEER_UNREACHABLE},
        std::tuple{"PROXY_ERROR", "HTTP proxy status code: 403", PYXIS_FAILURE_PROXY_REFUSED}}) {
        pyxis_ovpn client; client.snapshot.phase = PYXIS_RUNNING;
        api::Event event; event.name = name; event.error = event.fatal = true; event.info = info;
        client.event(event);
        api::Status closing; closing.error = true; closing.status = name;
        client.finish_status(closing);
        CHECK(read(client).failure == static_cast<uint32_t>(expected));
    }
    // A timeout names the proxy only while its own connection is pending.
    for (const bool reached : {false, true}) {
        pyxis_ovpn client; client.snapshot.phase = PYXIS_RUNNING;
        send(client, WAIT_PROXY);
        if (reached) send(client, WAIT);
        send(client, CONNECTION_TIMEOUT);
        CHECK(read(client).failure == static_cast<uint32_t>(reached ? PYXIS_FAILURE_PEER_UNREACHABLE : PYXIS_FAILURE_PROXY_UNREACHABLE));
    }
    {
        pyxis_ovpn client; char small[PYXIS_FAILURE_REASON_SIZE - 1];
        CHECK(pyxis_ovpn_failure_reason(&client, small, sizeof(small)) == PYXIS_INVALID_ARGUMENT && !small[0]);
        CHECK(pyxis_ovpn_failure_reason(nullptr, small, 0) == PYXIS_INVALID_ARGUMENT);
    }
    pyxis_ovpn informational; informational.snapshot.phase = PYXIS_RUNNING;
    send(informational, INFO);
    CHECK(!read(informational).failure); // Error-looking info is never parsed.
    pyxis_ovpn pending; pending.snapshot.phase = PYXIS_RUNNING;
    send(pending, AUTH_PENDING);
    status.status.clear(); pending.finish_status(status);
    CHECK(read(pending).failure == PYXIS_FAILURE_SIGN_IN_ENDED);
    pyxis_ovpn slow; slow.snapshot.phase = PYXIS_RUNNING;
    send(slow, AUTH_PENDING); send(slow, CONNECTION_TIMEOUT);
    status.status = "CONNECTION_TIMEOUT"; slow.finish_status(status);
    CHECK(read(slow).failure == PYXIS_FAILURE_SIGN_IN_TIMEOUT);
    pyxis_ovpn refused; refused.snapshot.phase = PYXIS_RUNNING;
    send(refused, AUTH_PENDING); send(refused, AUTH_FAILED);
    CHECK(read(refused).failure == PYXIS_FAILURE_AUTHENTICATION);
    pyxis_ovpn signed_in; signed_in.snapshot.phase = PYXIS_RUNNING;
    send(signed_in, AUTH_PENDING);
    CHECK(signed_in.tun_builder_new());
    send(signed_in, TRANSPORT_ERROR);
    CHECK(read(signed_in).failure == PYXIS_FAILURE_TRANSPORT);
    // Cancellation wins before late callback errors can invent another cause.
    for (unsigned n = 0; n < 20; ++n) {
        pyxis_ovpn client; client.snapshot.phase = PYXIS_RUNNING;
        client.cancel();
        std::thread callback([&] { send(client, AUTH_FAILED); send(client, TRANSPORT_ERROR); });
        callback.join();
        CHECK(!read(client).failure && !read(client).connected);
    }
}
