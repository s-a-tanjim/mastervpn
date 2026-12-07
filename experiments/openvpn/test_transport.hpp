#pragma once
#ifndef MVP_OVPN_TEST_TRANSPORT
#error "This transport is only for the lifecycle test target."
#endif
#include <functional>

// Keep the real engine waiting for transport, without opening sockets or
// pretending to complete a handshake. Core still owns its timers and events.
class WaitingTransport final : public openvpn::TransportClient {
    openvpn::TransportClientParent *parent;
    openvpn::Protocol protocol;
    openvpn_io::io_context &context;
    std::function<void()> negotiate;
public:
    WaitingTransport(openvpn::TransportClientParent *parent, openvpn::Protocol protocol,
        openvpn_io::io_context &context, std::function<void()> negotiate)
        : parent(parent), protocol(protocol), context(context), negotiate(std::move(negotiate)) {}
    void transport_start() override {
        parent->transport_wait();
        // Fixture callbacks run on Core's actual reactor after cross-thread access
        // is enabled, matching the lifetime of a later authenticated TUN request.
        if (negotiate) openvpn_io::post(context, negotiate);
    }
    void stop() override {}
    bool transport_send_const(const openvpn::Buffer &) override { return false; }
    bool transport_send(openvpn::BufferAllocated &) override { return false; }
    bool transport_send_queue_empty() override { return true; }
    bool transport_has_send_queue() override { return false; }
    void transport_stop_requeueing() override {}
    size_t transport_send_queue_size() override { return 0; }
    void reset_align_adjust(size_t) override {}
    openvpn::IP::Addr server_endpoint_addr() const override { return openvpn::IP::Addr::from_string("198.51.100.1"); }
    void server_endpoint_info(std::string &host, std::string &port, std::string &proto, std::string &ip) const override {
        host = ip = "198.51.100.1"; port = "1194"; proto = protocol.str();
    }
    openvpn::Protocol transport_protocol() const override { return protocol; }
    void transport_reparent(openvpn::TransportClientParent *value) override { parent = value; }
};
class WaitingTransportFactory final : public openvpn::TransportClientFactory {
    openvpn::Protocol protocol;
    std::function<void()> negotiate;
public:
    explicit WaitingTransportFactory(openvpn::Protocol protocol, std::function<void()> negotiate = {})
        : protocol(protocol), negotiate(std::move(negotiate)) {}
    openvpn::TransportClient::Ptr new_transport_client_obj(openvpn_io::io_context &context, openvpn::TransportClientParent *parent) override {
        return new WaitingTransport(parent, protocol, context, negotiate);
    }
};
