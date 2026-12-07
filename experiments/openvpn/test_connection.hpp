#pragma once

static void check_connection_observation() {
    auto send = [](mvp_ovpn &client, const char *name, bool error = false) {
        api::Event event; event.name = name; event.error = error;
        client.event(event);
    };
    auto read = [](mvp_ovpn &client) {
        mvp_snapshot snapshot{};
        CHECK(mvp_ovpn_snapshot(&client, &snapshot) == MVP_OK);
        return snapshot;
    };
    mvp_ovpn client;
    send(client, "CONNECTED");
    CHECK(!read(client).connected && !read(client).connection_generation);
    client.snapshot.phase = MVP_RUNNING; // Test-only callback stimulus; no network or fake handshake.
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
    CHECK(!read(client).connected && read(client).event == MVP_EVENT_ENGINE_ERROR);
    send(client, "CONNECTED");
    CHECK(!read(client).connected && read(client).failure == MVP_FAILURE_CERTIFICATE);
    mvp_ovpn overflow;
    overflow.snapshot.phase = MVP_RUNNING;
    overflow.snapshot.connection_generation = std::numeric_limits<uint64_t>::max();
    send(overflow, "CONNECTED");
    CHECK(!read(overflow).connected && read(overflow).event == MVP_EVENT_ENGINE_ERROR);
    CHECK(read(overflow).connection_generation == std::numeric_limits<uint64_t>::max());
    CHECK(read(overflow).failure == MVP_FAILURE_ENGINE);
    for (unsigned attempt = 0; attempt < 20; ++attempt) {
        mvp_ovpn raced;
        raced.snapshot.phase = MVP_RUNNING;
        std::thread callbacks([&] { for (unsigned n = 0; n < 50; ++n) send(raced, "CONNECTED"); });
        raced.cancel();
        callbacks.join();
        CHECK(!read(raced).connected);
        send(raced, "CONNECTED");
        CHECK(!read(raced).connected);
    }
}
