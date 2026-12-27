#pragma once

static void check_failure_projection() {
    using namespace openvpn::ClientEvent;
    auto send = [](mvp_ovpn &client, Type type) {
        Base native(type);
        api::Event event; event.name = native.name();
        event.error = native.is_error(); event.fatal = native.is_fatal();
        event.info = "synthetic-sensitive-text: TRANSPORT_ERROR AUTH_FAILED";
        client.event(event);
    };
    auto read = [](mvp_ovpn &client) {
        mvp_snapshot snapshot{};
        CHECK(mvp_ovpn_snapshot(&client, &snapshot) == MVP_OK);
        CHECK(!snapshot.reserved);
        return snapshot;
    };
    auto reason = [](mvp_ovpn &client) {
        char text[MVP_FAILURE_REASON_SIZE];
        CHECK(mvp_ovpn_failure_reason(&client, text, sizeof(text)) == MVP_OK);
        return std::string(text);
    };
    // Use pinned Core's event types, names and severity flags, not fabricated
    // handshakes or packet traffic. Each test starts with a fresh native owner.
    const std::pair<Type, uint32_t> cases[] = {
        {AUTH_FAILED, MVP_FAILURE_AUTHENTICATION}, {NEED_CREDS, MVP_FAILURE_AUTHENTICATION},
        {SESSION_EXPIRED, MVP_FAILURE_AUTHENTICATION}, {CERT_VERIFY_FAIL, MVP_FAILURE_CERTIFICATE},
        {SSL_CA_MD_TOO_WEAK, MVP_FAILURE_CERTIFICATE}, {SSL_CA_KEY_TOO_SMALL, MVP_FAILURE_CERTIFICATE},
        {TLS_ALERT_UNKNOWN_CA, MVP_FAILURE_CERTIFICATE}, {TLS_ALERT_CERTIFICATE_EXPIRED, MVP_FAILURE_CERTIFICATE},
        {TLS_ALERT_CERTIFICATE_REVOKED, MVP_FAILURE_CERTIFICATE}, {TLS_ALERT_BAD_CERTIFICATE, MVP_FAILURE_CERTIFICATE},
        {TLS_ALERT_UNSUPPORTED_CERTIFICATE, MVP_FAILURE_CERTIFICATE}, {EPKI_ERROR, MVP_FAILURE_CERTIFICATE},
        {UNSUPPORTED_FEATURE, MVP_FAILURE_UNSUPPORTED}, {TLS_VERSION_MIN, MVP_FAILURE_UNSUPPORTED},
        {TLS_ALERT_PROTOCOL_VERSION, MVP_FAILURE_UNSUPPORTED}, {COMPRESS_ERROR, MVP_FAILURE_UNSUPPORTED},
        {PROXY_NEED_CREDS, MVP_FAILURE_PROXY_AUTHENTICATION}, {PROXY_ERROR, MVP_FAILURE_PROXY_REFUSED},
        {TUN_ERROR, MVP_FAILURE_POLICY}, {TUN_SETUP_FAILED, MVP_FAILURE_POLICY}, {CLIENT_HALT, MVP_FAILURE_POLICY},
        {CONNECTION_TIMEOUT, MVP_FAILURE_PEER_UNREACHABLE}, {TRANSPORT_ERROR, MVP_FAILURE_TRANSPORT},
        {CLIENT_RESTART, MVP_FAILURE_TRANSPORT}, {CLIENT_SETUP, MVP_FAILURE_ENGINE},
        {TLS_ALERT_HANDSHAKE_FAILURE, MVP_FAILURE_ENGINE}, {TLS_ALERT_MISC, MVP_FAILURE_ENGINE},
    };
    for (const auto &[type, expected] : cases) {
        mvp_ovpn client; client.snapshot.phase = MVP_RUNNING;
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
    mvp_ovpn promoted; promoted.snapshot.phase = MVP_RUNNING;
    send(promoted, TRANSPORT_ERROR);
    send(promoted, AUTH_FAILED);
    send(promoted, CLIENT_SETUP);
    send(promoted, CONNECTION_TIMEOUT);
    send(promoted, CERT_VERIFY_FAIL);
    CHECK(read(promoted).failure == MVP_FAILURE_AUTHENTICATION && reason(promoted) == "AUTH_FAILED");
    // Returning an unclassified generic error must not obscure an earlier cause.
    api::Status status; status.error = true; status.message = "AUTH_FAILED: synthetic-secret";
    promoted.finish_status(status);
    CHECK(read(promoted).failure == MVP_FAILURE_AUTHENTICATION);
    mvp_ovpn unknown; unknown.snapshot.phase = MVP_RUNNING;
    unknown.finish_status(status);
    CHECK(read(unknown).failure == MVP_FAILURE_ENGINE && reason(unknown) == "ENGINE_ERROR");
    send(unknown, TRANSPORT_ERROR);
    CHECK(read(unknown).failure == MVP_FAILURE_ENGINE);
    for (const auto &[label, expected] : {
        std::pair{"TLS_ALERT_CERTIFICATE_REQUIRED", MVP_FAILURE_CERTIFICATE},
        std::pair{"NETWORK_EOF_ERROR", MVP_FAILURE_TRANSPORT},
        std::pair{"HANDSHAKE_TIMEOUT", MVP_FAILURE_PEER_UNREACHABLE},
        std::pair{"UNUSED_OPTIONS", MVP_FAILURE_UNSUPPORTED},
        std::pair{"AUTH_FAILED extra", MVP_FAILURE_ENGINE},
        std::pair{"", MVP_FAILURE_ENGINE}}) {
        mvp_ovpn client; client.snapshot.phase = MVP_RUNNING;
        status.status = label; client.finish_status(status);
        CHECK(read(client).failure == expected);
    }
    // A push this host refused names the refused option, and unexpected
    // characters end the label. A server's own halt is only that, whatever it
    // says: its words are neither shown nor a reason to reconnect.
    for (const auto &[refused, info, label, expected] : {
        std::tuple{"dhcp-option DOMAIN", "", "CLIENT_HALT (server push refused: dhcp-option DOMAIN)", MVP_FAILURE_POLICY},
        std::tuple{"up/tmp\nsecret", "", "CLIENT_HALT (server push refused: up", MVP_FAILURE_POLICY},
        std::tuple{"unsupported PUSH_UPDATE", "", "CLIENT_HALT (server push refused: unsupported PUSH_UPDATE)", MVP_FAILURE_SETTINGS_CHANGED},
        std::tuple{"", "synthetic-sensitive server halt text", "CLIENT_HALT", MVP_FAILURE_POLICY},
        std::tuple{"", "unsupported PUSH_UPDATE", "CLIENT_HALT", MVP_FAILURE_POLICY},
        std::tuple{"", "MasterVPN rejected server push: dhcp-option DOMAIN", "CLIENT_HALT", MVP_FAILURE_POLICY},
        std::tuple{"", "MasterVPN rejected server push: unsupported PUSH_UPDATE", "CLIENT_HALT", MVP_FAILURE_POLICY}}) {
        mvp_ovpn client; client.snapshot.phase = MVP_RUNNING;
        mastervpn::refused_push = refused;
        api::Event event; event.name = "CLIENT_HALT"; event.error = event.fatal = true; event.info = info;
        client.event(event);
        // Core's closing status repeats the event's name and must not blur the cause.
        api::Status closing; closing.error = true; closing.status = event.name; closing.message = info;
        client.finish_status(closing);
        CHECK(read(client).failure == static_cast<uint32_t>(expected) && reason(client) == label);
        CHECK(mastervpn::refused_push.empty());
    }
    // Causes told apart by this build's own fixed texts.
    for (const auto &[name, info, expected] : {
        std::tuple{"PROXY_ERROR", "MasterVPN proxy unreachable", MVP_FAILURE_PROXY_UNREACHABLE},
        std::tuple{"PROXY_ERROR", "MasterVPN proxy could not reach the server", MVP_FAILURE_PEER_UNREACHABLE},
        std::tuple{"PROXY_ERROR", "HTTP proxy status code: 403", MVP_FAILURE_PROXY_REFUSED}}) {
        mvp_ovpn client; client.snapshot.phase = MVP_RUNNING;
        api::Event event; event.name = name; event.error = event.fatal = true; event.info = info;
        client.event(event);
        api::Status closing; closing.error = true; closing.status = name;
        client.finish_status(closing);
        CHECK(read(client).failure == static_cast<uint32_t>(expected));
    }
    // A timeout names the proxy only while its own connection is pending.
    for (const bool reached : {false, true}) {
        mvp_ovpn client; client.snapshot.phase = MVP_RUNNING;
        send(client, WAIT_PROXY);
        if (reached) send(client, WAIT);
        send(client, CONNECTION_TIMEOUT);
        CHECK(read(client).failure == static_cast<uint32_t>(reached ? MVP_FAILURE_PEER_UNREACHABLE : MVP_FAILURE_PROXY_UNREACHABLE));
    }
    {
        mvp_ovpn client; char small[MVP_FAILURE_REASON_SIZE - 1];
        CHECK(mvp_ovpn_failure_reason(&client, small, sizeof(small)) == MVP_INVALID_ARGUMENT && !small[0]);
        CHECK(mvp_ovpn_failure_reason(nullptr, small, 0) == MVP_INVALID_ARGUMENT);
    }
    mvp_ovpn informational; informational.snapshot.phase = MVP_RUNNING;
    send(informational, INFO);
    CHECK(!read(informational).failure); // Error-looking info is never parsed.
    mvp_ovpn pending; pending.snapshot.phase = MVP_RUNNING;
    send(pending, AUTH_PENDING);
    status.status.clear(); pending.finish_status(status);
    CHECK(read(pending).failure == MVP_FAILURE_SIGN_IN_ENDED);
    mvp_ovpn slow; slow.snapshot.phase = MVP_RUNNING;
    send(slow, AUTH_PENDING); send(slow, CONNECTION_TIMEOUT);
    status.status = "CONNECTION_TIMEOUT"; slow.finish_status(status);
    CHECK(read(slow).failure == MVP_FAILURE_SIGN_IN_TIMEOUT);
    mvp_ovpn refused; refused.snapshot.phase = MVP_RUNNING;
    send(refused, AUTH_PENDING); send(refused, AUTH_FAILED);
    CHECK(read(refused).failure == MVP_FAILURE_AUTHENTICATION);
    mvp_ovpn signed_in; signed_in.snapshot.phase = MVP_RUNNING;
    send(signed_in, AUTH_PENDING);
    CHECK(signed_in.tun_builder_new());
    send(signed_in, TRANSPORT_ERROR);
    CHECK(read(signed_in).failure == MVP_FAILURE_TRANSPORT);
    // Cancellation wins before late callback errors can invent another cause.
    for (unsigned n = 0; n < 20; ++n) {
        mvp_ovpn client; client.snapshot.phase = MVP_RUNNING;
        client.cancel();
        std::thread callback([&] { send(client, AUTH_FAILED); send(client, TRANSPORT_ERROR); });
        callback.join();
        CHECK(!read(client).failure && !read(client).connected);
    }
}
