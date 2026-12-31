// What Core does with a datagram from anyone who can reach the client's port: the
// control channel up to TLS while it connects, and the data channel of a running
// session. The first byte picks which; each packet then follows its length.
#include "adapter.cpp"
#include "test_peer.hpp"
#include <memory>

namespace {
// Keep invariants active in optimized fuzz builds too.
void require(bool condition) { if (!condition) std::abort(); }

Time now;

struct Session {
    Peer client, server;
    static ProtoContext::ProtoConfig::Ptr end(bool server, bool epoch) {
        auto config = configuration(PYXIS_OVPN_TEST_CERTIFICATES, server, now);
        config->enable_op32 = true;
        config->remote_peer_id = 0;
        config->dc.set_use_epoch_keys(epoch);
        return config;
    }
    explicit Session(bool epoch) : client(end(false, epoch)), server(end(true, epoch)) {
        client.epoch_data = server.epoch_data = epoch;
        server.proto.start();
        client.proto.start();
        client.proto.flush(true);
        while (!client.outgoing.empty() || !server.outgoing.empty()) {
            pass(client, server);
            pass(server, client);
        }
        require(client.proto.data_channel_ready());
    }
    static void pass(Peer &from, Peer &to) {
        std::vector<BufferPtr> packets;
        packets.swap(from.outgoing);
        for (auto &packet : packets) {
            const auto type = to.proto.packet_type(*packet);
            require(type.is_control());
            to.proto.control_net_recv(type, std::move(packet));
        }
        to.proto.flush(true);
    }
};

template <typename Receive> void each_packet(Peer &client, const uint8_t *data, size_t size, Receive receive) {
    while (size >= 2) {
        const size_t length = std::min<size_t>(size_t(data[0]) << 8 | data[1], size - 2);
        // The most the transports read at once.
        BufferPtr packet = BufferAllocatedRc::Create();
        (*client.proto.conf().frame)[Frame::READ_LINK_UDP].prepare(*packet);
        packet->write(data + 2, std::min(length, packet->remaining()));
        receive(std::move(packet));
        data += 2 + length;
        size -= 2 + length;
    }
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    initialize();
    if (!size) return 0;
    const bool epoch = data[0] & 1, connecting = data[0] & 2;
    if (connecting) {
        Peer client(Session::end(false, epoch));
        client.proto.start();
        client.proto.flush(true);
        each_packet(client, data + 1, size - 1, [&](BufferPtr packet) {
            const auto type = client.proto.packet_type(*packet);
            if (!type.is_control()) return;
            client.proto.control_net_recv(type, std::move(packet));
            client.proto.flush(true);
        });
        require(!client.proto.data_channel_ready());
        return 0;
    }
    // A packet that is refused changes nothing, so one session serves every input.
    static Session usual(false), epochs(true);
    Peer &client = (epoch ? epochs : usual).client;
    each_packet(client, data + 1, size - 1, [&](BufferPtr packet) {
        const auto type = client.proto.packet_type(*packet);
        if (!type.is_data()) return;
        client.proto.data_decrypt(type, *packet);
        // Nobody else has the keys: nothing reaches the TUN and nothing ends.
        require(packet->empty() && !client.proto.invalidated());
    });
    return 0;
}
