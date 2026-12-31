#pragma once
#include <fstream>
#include <iterator>

static void check_sign_in() {
    static_assert(sizeof(pyxis_sign_in) == 2124);
    static_assert(offsetof(pyxis_sign_in, text) == 12);
    for (const auto &[keywords, seconds] : std::vector<std::pair<std::string, uint32_t>>{
        {"", 0}, {"timeout 60", 60}, {"a b,timeout 90", 90}, {"timeout 60,a b", 60}, {"timeout 99999999999", 86400},
        {"timeout", 0}, {"timeout ", 0}, {"timeout -1", 0}, {"timeout 6x", 0}, {"idle timeout 60", 0}})
        CHECK(SignIn::timeout(keywords) == seconds);
    const auto send = [](pyxis_ovpn &client, const char *name, const std::string &info) {
        api::Event event; event.name = name; event.info = info;
        client.event(event);
    };
    const auto read = [](pyxis_ovpn &client) {
        pyxis_sign_in offer;
        CHECK(pyxis_ovpn_sign_in_read(&client, &offer) == PYXIS_OK);
        for (size_t i = offer.length; i < sizeof(offer.text); ++i) CHECK(!offer.text[i]);
        return offer;
    };
    const std::string page = "WEB_AUTH::https://login.example.com/?code=1";
    pyxis_ovpn client; client.snapshot.phase = PYXIS_RUNNING; client.web_sign_in = true;
    send(client, "INFO", page);
    CHECK(read(client).state == PYXIS_SIGN_IN_NONE);
    send(client, "AUTH_PENDING", "timeout 60");
    CHECK(read(client).state == PYXIS_SIGN_IN_PENDING && read(client).timeout_seconds == 60 && !read(client).length);
    send(client, "INFO", "Welcome"); // Not a request.
    CHECK(read(client).state == PYXIS_SIGN_IN_PENDING);
    send(client, "INFO", page);
    send(client, "INFO", "OPEN_URL:https://other.example.com/"); // The first stands.
    const auto offer = read(client);
    CHECK(offer.state == PYXIS_SIGN_IN_REQUESTED && offer.timeout_seconds == 60);
    CHECK(std::string(reinterpret_cast<const char *>(offer.text), offer.length) == page);
    client.cancel();
    CHECK(read(client).state == PYXIS_SIGN_IN_NONE);
    for (const std::string &text : {std::string("OPEN_URL:https://example.com/\xe2\x80\xae"),
        "WEB_AUTH::" + std::string(PYXIS_SIGN_IN_MAX_TEXT, 'a')}) {
        pyxis_ovpn hostile; hostile.snapshot.phase = PYXIS_RUNNING; hostile.web_sign_in = true;
        send(hostile, "AUTH_PENDING", "");
        send(hostile, "INFO", text);
        CHECK(read(hostile).state == PYXIS_SIGN_IN_REFUSED && !read(hostile).length);
    }
    // Without the profile's consent no page is taken over.
    pyxis_ovpn plain; plain.snapshot.phase = PYXIS_RUNNING;
    send(plain, "AUTH_PENDING", "timeout 60");
    send(plain, "INFO", page);
    CHECK(plain.auth.state() == PYXIS_AUTH_WAITING && read(plain).state == PYXIS_SIGN_IN_NONE);
    pyxis_sign_in offer_out;
    CHECK(pyxis_ovpn_sign_in_read(nullptr, &offer_out) == PYXIS_INVALID_ARGUMENT);
}

static void check_auth_exchange(const char *fixture) {
    check_sign_in();
    CHECK(pyxis_ovpn_auth_join(nullptr, 1) == PYXIS_INVALID_ARGUMENT);
    for (int challenge : {0, 1, 2}) {
        openvpn::ClientCreds creds;
        creds.set_username("test");
        creds.set_password("synthetic");
        if (challenge != 2) creds.set_response("123456");
        if (challenge) creds.set_dynamic_challenge_cookie(challenge == 2 ? "CRV1::state:dGVzdA==:Approve" : "CRV1:R:state:dGVzdA==:Code", "test");
        const auto expected = creds.get_password();
        CHECK(creds.take_auth_password() == expected);
        bool refused = false;
        try { (void)creds.take_auth_password(); }
        catch (const openvpn::ErrorCode &error) { refused = error.code() == openvpn::Error::NEED_CREDS; }
        CHECK(refused);
        creds.set_session_id("test", "synthetic-token");
        CHECK(creds.take_auth_password() == "synthetic-token");
        CHECK(creds.take_auth_password() == "synthetic-token");
        creds.purge_session_id();
        refused = false;
        try { (void)creds.take_auth_password(); }
        catch (const openvpn::ErrorCode &error) { refused = error.code() == openvpn::Error::NEED_CREDS; }
        CHECK(refused);
    }
    openvpn::ClientCreds reusable;
    reusable.set_password("synthetic");
    CHECK(reusable.take_auth_password() == "synthetic");
    CHECK(reusable.take_auth_password() == "synthetic");
    static_assert(sizeof(pyxis_auth_offer) == 1048);
    static_assert(offsetof(pyxis_auth_offer, prompt) == 24);
    const std::string valid = "CRV1:R,E:opaque-state:dGVzdA==:One-time code";
    for (const std::string &value : std::vector<std::string>{
        "CRV1:X:state:dGVzdA==:Code", "CRV1:R,R:state:dGVzdA==:Code", "CRV1:R,:state:dGVzdA==:Code",
        "CRV1:R::dGVzdA==:Code", "CRV1:R:bad state:dGVzdA==:Code", "CRV1:R:state:***:Code",
        "CRV1:R:state::Code", "CRV1:R:state:AA==:Code", "CRV1:R:state:dGVzdA==:",
        "CRV1:R:state:dGVzdA==:Code\nnewline", "CRV1:R:state:dGVzdA==:Code\xc2\x85",
        "CRV1:R:state:dGVzdA==:Code\xe2\x80\xae", "CRV1:R:state:dGVzdA==:Code\xff",
        "CRV1:R:state:dGVzdA==:Code\xd8\x9c",
        "CRV1:R:" + std::string(257, 's') + ":dGVzdA==:Code",
        "CRV1:R:state:dGVzdA==:" + std::string(1025, 'c')
    }) {
        AuthExchange auth;
        CHECK(auth.set_dynamic(valid));
        CHECK(!auth.set_dynamic(value));
        const auto offer = auth.read();
        CHECK(offer.generation == 2 && offer.state == PYXIS_AUTH_INVALID && !offer.prompt_length);
        CHECK(auth.private_cookie().empty());
        for (auto byte : offer.prompt) CHECK(byte == 0);
    }
    AuthExchange auth;
    CHECK(auth.set_static("Code · 確認", false));
    const auto original = auth.read();
    CHECK(original.state == PYXIS_AUTH_STATIC && original.generation == 1 && !original.echo && original.response_required);
    auth.waiting();
    CHECK(auth.read().state == PYXIS_AUTH_WAITING && auth.read().generation == 2 && !auth.read().prompt_length);
    CHECK(auth.set_dynamic(valid));
    const auto pending = auth.read();
    CHECK(pending.state == PYXIS_AUTH_DYNAMIC && pending.generation == 3 && pending.echo && pending.response_required);
    CHECK(auth.pending(3) && !auth.pending(2));
    CHECK(auth.private_cookie() == valid);
    auth.consume();
    CHECK(!auth.pending(3) && auth.private_cookie().empty() && !auth.read().prompt_length);
    CHECK(auth.set_dynamic("CRV1::state:dGVzdA==:Approve sign-in"));
    CHECK(!auth.read().echo && !auth.read().response_required);
    auth.failed();
    CHECK(auth.read().state == PYXIS_AUTH_NONE && !auth.read().prompt_length && auth.private_cookie().empty());
    CHECK(auth.set_dynamic(valid));
    auth.cancel();
    CHECK(auth.read().state == PYXIS_AUTH_CANCELLED && auth.private_cookie().empty() && !auth.read().prompt_length);
    CHECK(!auth.set_dynamic(valid));
    auth.waiting(); auth.failed();
    CHECK(auth.read().state == PYXIS_AUTH_CANCELLED);
    CHECK(original.state == PYXIS_AUTH_STATIC); // Earlier returned records are owned copies.
    CHECK(AuthExchange::safe_text(std::string(1024, 'c'), 1024));
    CHECK(!AuthExchange::safe_text(std::string(1025, 'c'), 1024));
    CHECK(!AuthExchange::safe_text(std::string("a\0b", 3), 1024));
    AuthExchange ended;
    ended.waiting(); ended.finish();
    CHECK(ended.read().state == PYXIS_AUTH_NONE && !ended.read().prompt_length);
    CHECK(ended.set_dynamic(valid));
    const auto end_generation = ended.read().generation;
    ended.finish();
    CHECK(ended.pending(end_generation)); // A finished challenge attempt can be answered.
    std::ifstream file(fixture);
    CHECK(file.good());
    const std::string profile{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    auto create = [&] {
        pyxis_ovpn *client = nullptr;
        pyxis_profile_info info;
        CHECK(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(profile.data()), profile.size(), 0, &info, &client) == PYXIS_OK);
        return client;
    };
    for (int i = 0; i < 32; ++i) {
        auto *source = create();
        auto *target = create();
        const uint8_t username[] = "test", password[] = "synthetic", answer[] = "123456";
        CHECK(pyxis_ovpn_credentials(source, username, sizeof(username)-1, password, sizeof(password)-1, nullptr, 0) == PYXIS_OK);
        CHECK(pyxis_ovpn_auth_join(source, 0) == PYXIS_INVALID_ARGUMENT);
        CHECK(pyxis_ovpn_auth_join(source, 1) == PYXIS_INVALID_STATE);
        CHECK(pyxis_ovpn_test_prepare_auth(source, 1) == PYXIS_OK);
        CHECK(pyxis_ovpn_start(source) == PYXIS_OK);
        pyxis_snapshot snapshot;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        do {
            CHECK(pyxis_ovpn_snapshot(source, &snapshot) == PYXIS_OK);
            if (snapshot.phase != PYXIS_RUNNING) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        } while (std::chrono::steady_clock::now() < deadline);
        CHECK(snapshot.phase == PYXIS_FAILED);
        pyxis_auth_offer challenge;
        CHECK(pyxis_ovpn_auth_read(source, &challenge) == PYXIS_OK && challenge.state == PYXIS_AUTH_DYNAMIC);
        if (i % 4 == 0) {
            if (i % 8 == 0) CHECK(pyxis_ovpn_auth_join(source, challenge.generation) == PYXIS_OK);
            api::Event failure; failure.name = "CERT_VERIFY_FAIL"; failure.error = true;
            source->event(failure);
            CHECK(pyxis_ovpn_auth_join(source, challenge.generation) == PYXIS_INVALID_STATE);
            CHECK(pyxis_ovpn_auth_reply(source, challenge.generation, target, answer, sizeof(answer)-1) == PYXIS_INVALID_STATE);
            CHECK(pyxis_ovpn_snapshot(source, &snapshot) == PYXIS_OK && snapshot.failure == PYXIS_FAILURE_CERTIFICATE);
            CHECK(pyxis_ovpn_destroy(source) == PYXIS_OK && pyxis_ovpn_destroy(target) == PYXIS_OK);
            continue;
        }
        if (i % 2) {
            std::atomic<bool> go{false};
            int joined = -1;
            std::thread joiner([&] { while (!go.load()) std::this_thread::yield(); joined = pyxis_ovpn_auth_join(source, challenge.generation); });
            std::thread cancel([&] { while (!go.load()) std::this_thread::yield(); CHECK(pyxis_ovpn_cancel(source) == PYXIS_OK); });
            go.store(true); joiner.join(); cancel.join();
            CHECK(joined == PYXIS_OK || joined == PYXIS_INVALID_STATE);
            if (joined == PYXIS_OK) CHECK(!source->worker.joinable());
            CHECK(pyxis_ovpn_auth_join(source, challenge.generation) == PYXIS_INVALID_STATE);
            CHECK(pyxis_ovpn_auth_reply(source, challenge.generation, target, answer, sizeof(answer)-1) == PYXIS_INVALID_STATE);
            CHECK(pyxis_ovpn_auth_read(source, &challenge) == PYXIS_OK && challenge.state == PYXIS_AUTH_CANCELLED && !challenge.prompt_length);
            CHECK(source->auth.private_cookie().empty());
            CHECK(pyxis_ovpn_destroy(source) == PYXIS_OK && pyxis_ovpn_destroy(target) == PYXIS_OK);
            continue;
        }
        CHECK(pyxis_ovpn_auth_reply(source, challenge.generation, target, answer, sizeof(answer)-1) == PYXIS_INVALID_STATE);
        CHECK(pyxis_ovpn_auth_join(source, challenge.generation) == PYXIS_OK);
        CHECK(!source->worker.joinable());
        std::atomic<bool> go{false};
        int result = -1;
        std::thread reply([&] {
            while (!go.load()) std::this_thread::yield();
            result = pyxis_ovpn_auth_reply(source, challenge.generation, target, answer, sizeof(answer)-1);
        });
        std::thread cancel([&] {
            while (!go.load()) std::this_thread::yield();
            CHECK(pyxis_ovpn_cancel(source) == PYXIS_OK);
        });
        go.store(true);
        reply.join(); cancel.join();
        CHECK(result == PYXIS_OK || result == PYXIS_INVALID_STATE);
        CHECK(pyxis_ovpn_auth_read(source, &challenge) == PYXIS_OK && challenge.state == PYXIS_AUTH_CANCELLED && !challenge.prompt_length);
        CHECK(source->auth.private_cookie().empty()); // Both callers have joined.
        CHECK(pyxis_ovpn_auth_read(target, &challenge) == PYXIS_OK);
        CHECK(challenge.state == (result == PYXIS_OK ? PYXIS_AUTH_CONSUMED : PYXIS_AUTH_NONE));
        CHECK(pyxis_ovpn_test_auth_credentials(target, 1) == (result == PYXIS_OK ? PYXIS_OK : PYXIS_INVALID_STATE));
        CHECK(pyxis_ovpn_destroy(source) == PYXIS_OK && pyxis_ovpn_destroy(target) == PYXIS_OK);
    }
    std::puts("OpenVPN authentication: bounded prompts, cookie validation, generations, consumption, and cancellation passed.");
}
