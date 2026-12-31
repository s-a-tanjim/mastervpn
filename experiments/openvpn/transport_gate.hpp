#pragma once
#include "remote_selection.hpp"
#include "review_limit.hpp"
#include "transport_socket.hpp"
#include <chrono>
#include <condition_variable>
#include <limits>
#include <mutex>

// The gate owns a private socket duplicate only while Core's callback is blocked.
// OS policy belongs to the trusted host; no approval is implicit in a proposal.
template<class Socket = PlatformTransportSocket> class TransportGate {
    std::mutex mutex_;
    std::condition_variable changed_;
    Socket socket_;
    pyxis_transport_offer offer_{};
    bool halted_ = false;
    bool active_ = false;
    const std::chrono::milliseconds timeout_;
    std::chrono::steady_clock::time_point deadline_;
    void finish(uint32_t state, uint32_t error = PYXIS_TRANSPORT_NO_ERROR) {
        socket_.close();
        const auto generation = offer_.generation;
        offer_ = {}; offer_.generation = generation; offer_.state = state; offer_.error = error;
        changed_.notify_all();
    }
    bool expired() {
        if (std::chrono::steady_clock::now() < deadline_) return false;
        finish(PYXIS_TRANSPORT_TIMED_OUT); return true;
    }
protected:
#ifdef PYXIS_OVPN_TEST_TRANSPORT
    virtual void test_before_release() noexcept {}
#endif
public:
#ifdef PYXIS_OVPN_TEST_TRANSPORT
    virtual ~TransportGate() = default;
#endif
    explicit TransportGate(Socket socket = {}, std::chrono::milliseconds timeout = review_limit)
        : socket_(std::move(socket)), timeout_(timeout) {}
    bool protect(openvpn_io::detail::socket_type fd, const pyxis_transport_target &target, const std::string &remote, bool ipv6) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (halted_) return false;
        if (active_) {
            finish(PYXIS_TRANSPORT_INVALID, PYXIS_TRANSPORT_BAD_ORDER); return false;
        }
        active_ = true;
        struct Reset { bool &active; ~Reset() { active = false; } } reset{active_};
        if (offer_.generation == std::numeric_limits<uint64_t>::max()) {
            finish(PYXIS_TRANSPORT_INVALID, PYXIS_TRANSPORT_LIMIT); return false;
        }
        const auto generation = offer_.generation + 1;
        offer_ = {}; offer_.generation = generation; offer_.target = target;
        try {
            const auto parsed = openvpn::IP::Addr::from_string(remote);
            pyxis_ip actual{}; actual.family = parsed.is_ipv6() ? 6 : 4;
            parsed.to_byte_string_variable(actual.bytes);
            if (!RemoteSelection::valid(target) || remote.find('%') != std::string::npos
                || ipv6 != parsed.is_ipv6() || actual.family != target.remote.family
                || !std::equal(actual.bytes, actual.bytes + 16, target.remote.bytes)) {
                finish(PYXIS_TRANSPORT_INVALID, PYXIS_TRANSPORT_MISMATCH); return false;
            }
            deadline_ = std::chrono::steady_clock::now() + timeout_;
            if (!socket_.capture(fd, offer_)) {
                finish(PYXIS_TRANSPORT_INVALID, PYXIS_TRANSPORT_BAD_SOCKET); return false;
            }
            if (expired()) return false;
            offer_.state = PYXIS_TRANSPORT_REVIEW;
            changed_.notify_all();
            changed_.wait_until(lock, deadline_, [&] { return offer_.state != PYXIS_TRANSPORT_REVIEW; });
            if (offer_.state == PYXIS_TRANSPORT_REVIEW) { finish(PYXIS_TRANSPORT_TIMED_OUT); return false; }
#ifdef PYXIS_OVPN_TEST_TRANSPORT
            lock.unlock(); test_before_release(); lock.lock();
#endif
            if (offer_.state != PYXIS_TRANSPORT_APPROVED || halted_ || expired()) return false;
            finish(PYXIS_TRANSPORT_RELEASED);
            return true;
        } catch (...) { finish(PYXIS_TRANSPORT_INVALID, PYXIS_TRANSPORT_BAD_SOCKET); return false; }
    }
    pyxis_transport_offer read() {
        std::lock_guard<std::mutex> lock(mutex_);
        return offer_;
    }
    int reject(uint64_t generation) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offer_.state != PYXIS_TRANSPORT_REVIEW || offer_.generation != generation || expired()) return PYXIS_INVALID_STATE;
        finish(PYXIS_TRANSPORT_REJECTED); return PYXIS_OK;
    }
    // Phones: a duplicate of the socket under review for the host to protect.
    // The caller closes it; the original stays held here.
    int lend(uint64_t generation, int32_t &fd) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (halted_ || offer_.state != PYXIS_TRANSPORT_REVIEW || offer_.generation != generation || expired()) return PYXIS_INVALID_STATE;
        fd = socket_.lend();
        return fd < 0 ? PYXIS_ENGINE_ERROR : PYXIS_OK;
    }
    // `value` is the Linux SO_MARK, or the Windows or macOS interface index (Socket decides).
    int approve(uint64_t generation, uint32_t value) {
        if (!value) return PYXIS_INVALID_ARGUMENT;
        std::lock_guard<std::mutex> lock(mutex_);
        if (halted_ || offer_.state != PYXIS_TRANSPORT_REVIEW || offer_.generation != generation || expired()) return PYXIS_INVALID_STATE;
        if (!socket_.approve(offer_, value)) {
            finish(PYXIS_TRANSPORT_INVALID, PYXIS_TRANSPORT_BAD_SOCKET); return PYXIS_UNSUPPORTED;
        }
        if (expired()) return PYXIS_INVALID_STATE;
        // Only REVIEW exposes metadata; retain the duplicate until the callback resumes.
        const auto generation_copy = offer_.generation;
        offer_ = {}; offer_.generation = generation_copy; offer_.state = PYXIS_TRANSPORT_APPROVED;
        changed_.notify_all(); return PYXIS_OK;
    }
    void cancel() {
        std::lock_guard<std::mutex> lock(mutex_);
        halted_ = true; finish(PYXIS_TRANSPORT_CANCELLED);
    }
    void close() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offer_.state == PYXIS_TRANSPORT_REVIEW || offer_.state == PYXIS_TRANSPORT_APPROVED
            || offer_.state == PYXIS_TRANSPORT_RELEASED) finish(PYXIS_TRANSPORT_CLOSED);
    }
#ifdef PYXIS_OVPN_TEST_TRANSPORT
    void test_enable_pipe() { socket_.enable_pipe(); }
#endif
};
