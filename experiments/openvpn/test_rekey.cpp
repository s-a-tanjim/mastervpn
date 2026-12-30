// Core's switch to a renewed key, as this build patches it, and what it does with
// forged data packets: both ends run in memory on a simulated clock.
#include "adapter.cpp"
#include "test_peer.hpp"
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

// Whoever can send to the client's port can send these. None may come out as a
// packet for the TUN, and none may end the session.
void forge(Peer &client, bool epoch) {
    const auto refused = [&](const std::string &wire) {
        BufferPtr packet = BufferAllocatedRc::Create();
        (*client.proto.conf().frame)[Frame::READ_LINK_UDP].prepare(*packet);
        packet->write(reinterpret_cast<const unsigned char *>(wire.data()), wire.size());
        const auto type = client.proto.packet_type(*packet);
        if (type.is_data()) client.proto.data_decrypt(type, *packet);
        CHECK(!type.is_data() || packet->empty());
        CHECK(!client.proto.invalidated());
    };
    const std::string payload("\x45synthetic packet that nobody encrypted", 40);
    const std::string data_v1(1, char(6 << 3)), data_v2("\x48\0\0\0", 4);
    for (const std::string &op : {data_v1, data_v2}) {
        for (size_t size = 0; size <= payload.size(); ++size) refused(op + payload.substr(0, size));
        // Epochs the client has no key for, one it expects next, and the present one.
        for (const char *number : {"\0\0\0\0\0\0\0\1", "\0\1\0\0\0\0\0\1", "\0\2\0\0\0\0\0\1", "\xff\xff\0\0\0\0\0\1"})
            refused(op + std::string(number, 8) + payload);
    }
    std::printf("Forged packets, %s keys: refused\n", epoch ? "epoch" : "usual");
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
    check("Server asks for renewals without pause", [&](Peer &client, Peer &server) {
        request_renewal(client, server);
        server.proto.renegotiate();
        server.proto.flush(true);
        deliver(server, client);
        CHECK(client.outgoing.empty());
        // It repeats the request, which is answered once the pause is over.
        now += Time::Duration::seconds(3);
        server.proto.housekeeping();
        deliver(server, client);
        CHECK(!client.outgoing.empty());
        client.outgoing.clear();
        CHECK(send(client) == 1);
    });
    check("Forged renewals come first", [&](Peer &client, Peer &server) {
        client.outgoing.clear();
        server.proto.renegotiate();
        server.proto.flush(true);
        CHECK(server.outgoing.size() == 1);
        // The first byte alone says that it asks for the next key.
        BufferPtr forged = BufferAllocatedRc::Create();
        (*client.proto.conf().frame)[Frame::READ_LINK_UDP].prepare(*forged);
        forged->write(server.outgoing.front()->c_data(), 1);
        const auto type = client.proto.packet_type(*forged);
        CHECK(type.is_soft_reset());
        client.proto.control_net_recv(type, std::move(forged));
        client.proto.flush(true);
        CHECK(client.outgoing.empty());
        deliver(server, client);
        CHECK(!client.outgoing.empty());
        client.outgoing.clear();
        CHECK(send(client) == 1);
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
    for (const bool epoch : {false, true}) {
        keys.clear();
        const auto client_config = configuration(argv[1], false, now), server_config = configuration(argv[1], true, now);
        for (const auto &config : {client_config, server_config}) {
            // Epoch keys come only with the peer ID that a server pushes along.
            config->enable_op32 = true;
            config->remote_peer_id = 0;
            config->dc.set_use_epoch_keys(epoch);
        }
        Peer client(client_config), server(server_config);
        client.epoch_data = server.epoch_data = epoch;
        server.proto.start();
        client.proto.start();
        client.proto.flush(true);
        run(client, server, now, 5);
        CHECK(client.proto.data_channel_ready());
        forge(client, epoch);
        // The session still carries what the server encrypted.
        send(client);
    }
    std::puts("OpenVPN rekeying: the newest ready key is used and never an older one.");
}
