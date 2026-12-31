#pragma once
#include <memory>

struct SocketTestState {
    int duplicate = -1;
    uint32_t mark = 0;
    bool refuse = false;
};
class TestGateSocket {
    std::shared_ptr<SocketTestState> state_;
    openvpn::ScopedFD fd_;
public:
    explicit TestGateSocket(std::shared_ptr<SocketTestState> state) : state_(std::move(state)) {}
    bool capture(int fd, pyxis_transport_offer &offer) {
        fd_.reset(::fcntl(fd, F_DUPFD_CLOEXEC, 0));
        state_->duplicate = fd_();
        if (!fd_.defined()) return false;
        offer.socket_cookie = 5; offer.namespace_device = 6; offer.namespace_inode = 7;
        return true;
    }
    bool approve(const pyxis_transport_offer &offer, uint32_t mark) {
        CHECK(offer.socket_cookie == 5 && offer.namespace_device == 6 && offer.namespace_inode == 7);
        if (state_->refuse) return false;
        state_->mark = mark; return true;
    }
    void close() { fd_.reset(); }
};
template<class Gate> static pyxis_transport_offer socket_review(Gate &gate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    do {
        const auto offer = gate.read();
        if (offer.state == PYXIS_TRANSPORT_REVIEW) return offer;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (std::chrono::steady_clock::now() < deadline);
    CHECK(false); return {};
}
class PausedSocketGate : public TransportGate<TestGateSocket> {
public:
    std::atomic<bool> arrived{false}, proceed{false};
    explicit PausedSocketGate(std::shared_ptr<SocketTestState> state) : TransportGate(TestGateSocket(state)) {}
    void test_before_release() noexcept override {
        arrived.store(true);
        while (!proceed.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
};
static void check_socket_gate() {
    static_assert(sizeof(pyxis_transport_offer) == 72);
    static_assert(offsetof(pyxis_transport_offer, target) == 16);
    static_assert(offsetof(pyxis_transport_offer, mark) == 44);
    static_assert(offsetof(pyxis_transport_offer, socket_cookie) == 48);
    static_assert(offsetof(pyxis_transport_offer, namespace_inode) == 64);
    const pyxis_transport_target target{{4, {198, 51, 100, 1}}, 1194, PYXIS_TRANSPORT_UDP};
#ifndef PYXIS_OVPN_PHONE
    LinuxTransportSocket::Facts facts;
    facts.domain = AF_INET; facts.type = SOCK_DGRAM; facts.protocol = IPPROTO_UDP;
    facts.cookie = 5; facts.device = 6; facts.inode = 7;
    facts.socket = facts.unconnected = facts.unbound = facts.current_namespace = true;
    CHECK(LinuxTransportSocket::matches(facts, target));
    for (int mutation = 0; mutation < 11; ++mutation) {
        auto bad = facts;
        switch (mutation) {
        case 0: bad.domain = AF_INET6; break;
        case 1: bad.type = SOCK_STREAM; break;
        case 2: bad.protocol = IPPROTO_TCP; break;
        case 3: bad.listening = 1; break;
        case 4: bad.mark = 42; break;
        case 5: bad.cookie = 0; break;
        case 6: bad.inode = 0; break;
        case 7: bad.socket = false; break;
        case 8: bad.unconnected = false; break;
        case 9: bad.unbound = false; break;
        case 10: bad.current_namespace = false; break;
        }
        CHECK(!LinuxTransportSocket::matches(bad, target));
    }
#endif
    int pipes[2]; CHECK(::pipe2(pipes, O_CLOEXEC) == 0);
    openvpn::ScopedFD reader(pipes[0]), writer(pipes[1]);
    // Ordinary inspection never accepts the test fixture as a socket.
    TransportGate<> ordinary;
    CHECK(!ordinary.protect(reader(), target, "198.51.100.1", false));
    CHECK(ordinary.read().state == PYXIS_TRANSPORT_INVALID && ordinary.read().error == PYXIS_TRANSPORT_BAD_SOCKET);
    CHECK(::fcntl(reader(), F_GETFD) >= 0);
    auto state = std::make_shared<SocketTestState>();
    TransportGate<TestGateSocket> gate{TestGateSocket(state)};
    for (const auto &address : {"198.51.100.2", "2001:db8::1", "invalid"}) {
        CHECK(!gate.protect(reader(), target, address, false));
        CHECK(gate.read().state == PYXIS_TRANSPORT_INVALID && state->duplicate == -1);
    }
    CHECK(!gate.protect(reader(), target, "198.51.100.1", true));
    bool allowed = false;
    for (int mode = 0; mode < 4; ++mode) {
        state->refuse = mode == 2;
        std::thread worker([&] { allowed = gate.protect(reader(), target, "198.51.100.1", false); });
        const auto offer = socket_review(gate);
        CHECK(offer.generation && offer.target.port == 1194 && offer.socket_cookie == 5 && !offer.mark);
        CHECK(::fcntl(state->duplicate, F_GETFD) & FD_CLOEXEC);
        CHECK(gate.approve(offer.generation + 1, 42) == PYXIS_INVALID_STATE);
        CHECK(gate.approve(offer.generation, 0) == PYXIS_INVALID_ARGUMENT);
        CHECK(gate.reject(offer.generation + 1) == PYXIS_INVALID_STATE);
        if (mode == 0) CHECK(gate.reject(offer.generation) == PYXIS_OK);
        else if (mode == 1) gate.close();
        else CHECK(gate.approve(offer.generation, 42) == (mode == 2 ? PYXIS_UNSUPPORTED : PYXIS_OK));
        worker.join();
        CHECK(allowed == (mode == 3));
        CHECK(gate.read().state == (mode == 0 ? PYXIS_TRANSPORT_REJECTED : mode == 1 ? PYXIS_TRANSPORT_CLOSED
            : mode == 2 ? PYXIS_TRANSPORT_INVALID : PYXIS_TRANSPORT_RELEASED));
        CHECK(!gate.read().target.port && !gate.read().socket_cookie && !gate.read().namespace_inode);
        CHECK(gate.approve(offer.generation, 42) == PYXIS_INVALID_STATE);
        CHECK(::fcntl(state->duplicate, F_GETFD) < 0 && errno == EBADF);
        CHECK(::fcntl(reader(), F_GETFD) >= 0);
    }
    CHECK(state->mark == 42);
    TransportGate<TestGateSocket> timed{TestGateSocket(state), std::chrono::milliseconds(20)};
    CHECK(!timed.protect(reader(), target, "198.51.100.1", false));
    CHECK(timed.read().state == PYXIS_TRANSPORT_TIMED_OUT);
    CHECK(timed.approve(timed.read().generation, 42) == PYXIS_INVALID_STATE);
    PausedSocketGate paused(state);
    std::thread worker([&] { allowed = paused.protect(reader(), target, "198.51.100.1", false); });
    const auto pending = socket_review(paused);
    CHECK(paused.approve(pending.generation, 42) == PYXIS_OK);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!paused.arrived.load()) { CHECK(std::chrono::steady_clock::now() < deadline); std::this_thread::yield(); }
    CHECK(paused.read().state == PYXIS_TRANSPORT_APPROVED && !paused.read().socket_cookie);
    paused.cancel(); paused.proceed.store(true); worker.join();
    CHECK(!allowed && paused.read().state == PYXIS_TRANSPORT_CANCELLED);
    CHECK(!paused.protect(reader(), target, "198.51.100.1", false));
    for (int iteration = 0; iteration < 25; ++iteration) {
        auto race_state = std::make_shared<SocketTestState>();
        TransportGate<TestGateSocket> race{TestGateSocket(race_state)};
        std::thread engine([&] { (void)race.protect(reader(), target, "198.51.100.1", false); });
        const auto offer = socket_review(race);
        std::thread approve([&] { const int result = race.approve(offer.generation, 42); CHECK(result == PYXIS_OK || result == PYXIS_INVALID_STATE); });
        race.cancel(); approve.join(); engine.join();
        CHECK(race.read().state == PYXIS_TRANSPORT_CANCELLED);
        CHECK(::fcntl(race_state->duplicate, F_GETFD) < 0 && errno == EBADF);
        CHECK(::fcntl(reader(), F_GETFD) >= 0);
    }
}
