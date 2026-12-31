#pragma once

static void check_connection_observation() {
    auto send = [](pyxis_ovpn &client, const char *name, bool error = false) {
        api::Event event; event.name = name; event.error = error;
        client.event(event);
    };
    auto read = [](pyxis_ovpn &client) {
        pyxis_snapshot snapshot{};
        CHECK(pyxis_ovpn_snapshot(&client, &snapshot) == PYXIS_OK);
        return snapshot;
    };
    pyxis_ovpn client;
    send(client, "CONNECTED");
    CHECK(!read(client).connected && !read(client).connection_generation);
    client.snapshot.phase = PYXIS_RUNNING; // Test-only callback stimulus; no network or fake handshake.
    send(client, "CONNECTED");
    send(client, "CONNECTED");
    CHECK(read(client).connected && read(client).connection_generation == 1);
    send(client, "INFO");
    CHECK(read(client).connected);
    uint64_t generation = 1;
    for (const char *name : {"RECONNECTING", "DISCONNECTED", "CONNECTING", "PAUSE", "RESUME", "AUTH_PENDING"}) {
        send(client, name);
        CHECK(!read(client).connected && read(client).connection_generation == generation);
        send(client, "CONNECTED");
        CHECK(read(client).connected && read(client).connection_generation == ++generation);
    }
    send(client, "CERT_VERIFY_FAIL", true);
    CHECK(!read(client).connected && read(client).event == PYXIS_EVENT_ENGINE_ERROR);
    send(client, "CONNECTED");
    CHECK(!read(client).connected && read(client).failure == PYXIS_FAILURE_CERTIFICATE);
    pyxis_ovpn overflow;
    overflow.snapshot.phase = PYXIS_RUNNING;
    overflow.snapshot.connection_generation = std::numeric_limits<uint64_t>::max();
    send(overflow, "CONNECTED");
    CHECK(!read(overflow).connected && read(overflow).event == PYXIS_EVENT_ENGINE_ERROR);
    CHECK(read(overflow).connection_generation == std::numeric_limits<uint64_t>::max());
    CHECK(read(overflow).failure == PYXIS_FAILURE_ENGINE);
    for (unsigned attempt = 0; attempt < 20; ++attempt) {
        pyxis_ovpn raced;
        raced.snapshot.phase = PYXIS_RUNNING;
        std::thread callbacks([&] { for (unsigned n = 0; n < 50; ++n) send(raced, "CONNECTED"); });
        raced.cancel();
        callbacks.join();
        CHECK(!read(raced).connected);
        send(raced, "CONNECTED");
        CHECK(!read(raced).connected);
    }
}
