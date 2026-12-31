#pragma once
#include "adapter.h"
#include "review_limit.hpp"
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <mutex>
#if defined(PYXIS_OVPN_PHONE)
#include <fcntl.h>
#include <openvpn/common/scoped_fd.hpp>
#include "phone_packets.hpp"
#elif defined(__linux__)
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <openvpn/common/scoped_fd.hpp>
#include "linux_tun_format.hpp"
#elif defined(__APPLE__)
#include <fcntl.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <openvpn/common/scoped_fd.hpp>
#endif
#if defined(__linux__) || defined(__APPLE__)
#define PYXIS_OVPN_TUN_FD 1
#endif

// Core calls the builder on its worker. The host sees only a sealed proposal.
// No callback changes routing, DNS, or protection. The host owns OS setup.
class NegotiatingClient : public openvpn::ClientAPI::OpenVPNClient {
    std::mutex offer_mutex;
    std::condition_variable offer_changed;
    pyxis_tun_offer draft{};
    bool halted = false;
    unsigned fields = 0;
    const std::chrono::milliseconds review_timeout;
    std::chrono::steady_clock::time_point review_deadline;
#if defined(PYXIS_OVPN_TUN_FD)
    openvpn::ScopedFD pending_fd;
#endif
#if defined(PYXIS_OVPN_PHONE)
    // The descriptor Core uses and never closes; see core_retains_tun.
    openvpn::ScopedFD retained_fd;
#endif
#if defined(_WIN32)
    pyxis_wintun_io pending_io{};
#endif
    enum Field { Layer = 1, Mtu = 2, Remote = 4, Families4 = 8, Families6 = 16, LocalDns = 32 };

    void finish_locked(uint32_t state, uint32_t error = PYXIS_TUN_NO_ERROR) {
#if defined(PYXIS_OVPN_TUN_FD)
        pending_fd.reset();
#endif
#if defined(_WIN32)
        pending_io = {};
#endif
        const auto generation = draft.generation;
        draft = {};
        draft.generation = generation;
        draft.state = state;
        draft.error = error;
        offer_changed.notify_all();
    }
    bool fail(uint32_t error) {
        finish_locked(PYXIS_TUN_INVALID, error);
        return false;
    }
    template<class F> bool edit(F &&operation) {
        std::lock_guard<std::mutex> lock(offer_mutex);
        if (draft.state != PYXIS_TUN_BUILDING) {
            if (draft.state == PYXIS_TUN_REVIEW || draft.state == PYXIS_TUN_APPROVED) return fail(PYXIS_TUN_BAD_ORDER);
            return false;
        }
        try { return operation(); }
        catch (...) { return fail(PYXIS_TUN_BAD_VALUE); }
    }
    static pyxis_ip address(const std::string &value, bool ipv6) {
        const auto parsed = openvpn::IP::Addr::from_string(value);
        if ((parsed.version() == openvpn::IP::Addr::V6) != ipv6)
            throw std::invalid_argument("Address family mismatch");
        pyxis_ip result{};
        result.family = ipv6 ? 6 : 4;
        parsed.to_byte_string_variable(result.bytes);
        return result;
    }
    static bool valid_prefix(int prefix, bool ipv6) { return prefix >= 0 && prefix <= (ipv6 ? 128 : 32); }
#if defined(__APPLE__) && !defined(PYXIS_OVPN_PHONE)
    // A read-write utun control socket: Core then reads and writes packets
    // behind the 4-byte address-family header (tun_prefix on macOS).
    static bool utun_device(int fd) {
        const int flags = ::fcntl(fd, F_GETFL);
        if (flags < 0 || (flags & O_ACCMODE) != O_RDWR) return false;
        sockaddr_ctl peer{};
        socklen_t length = sizeof(peer);
        if (::getpeername(fd, reinterpret_cast<sockaddr *>(&peer), &length) < 0 || length < sizeof(peer)
            || peer.sc_family != AF_SYSTEM || peer.ss_sysaddr != AF_SYS_CONTROL) return false;
        char name[IFNAMSIZ + 1] = {};
        length = IFNAMSIZ;
        return ::getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length) == 0
            && std::strncmp(name, "utun", 4) == 0;
    }
#endif
    bool route(const std::string &value, int prefix, int metric, bool ipv6, bool exclude) {
        return edit([&] {
            if (!valid_prefix(prefix, ipv6) || metric < -1 || metric > 1000000) return fail(PYXIS_TUN_BAD_VALUE);
            if (draft.route_count == PYXIS_TUN_MAX_ROUTES) return fail(PYXIS_TUN_LIMIT);
            pyxis_tun_route candidate{address(value, ipv6), static_cast<uint32_t>(prefix), metric, static_cast<uint32_t>(exclude)};
            for (int bit = prefix; bit < (ipv6 ? 128 : 32); ++bit)
                if (candidate.network.bytes[bit / 8] & (0x80 >> (bit % 8))) return fail(PYXIS_TUN_BAD_VALUE);
            draft.routes[draft.route_count++] = candidate;
            return true;
        });
    }
    bool unsupported() { return edit([&] { return fail(PYXIS_TUN_UNSUPPORTED); }); }

protected:
    explicit NegotiatingClient(std::chrono::milliseconds timeout = review_limit)
        : review_timeout(timeout) {}
#if defined(PYXIS_OVPN_PHONE)
    // On iOS Core leaves the descriptor open when it is done with it (retain_sd).
    // It then stays ours, until a next one or the end of this object, which
    // comes after the worker has joined.
#if defined(OPENVPN_PLATFORM_IPHONE)
    bool core_retains_tun = true;
#else
    bool core_retains_tun = false;
#endif
#endif
#ifdef PYXIS_OVPN_TEST_TRANSPORT
    virtual void test_before_handoff() {} // Deterministic cancellation at the ownership seam.
#endif

public:
    pyxis_tun_offer read_offer() {
        std::lock_guard<std::mutex> lock(offer_mutex);
        if (draft.state == PYXIS_TUN_REVIEW) return draft;
        pyxis_tun_offer result{};
        result.generation = draft.generation;
        result.state = draft.state;
        result.error = draft.error;
        return result;
    }
    bool reject_offer(uint64_t generation) {
        std::lock_guard<std::mutex> lock(offer_mutex);
        if (draft.state != PYXIS_TUN_REVIEW || draft.generation != generation) return false;
        finish_locked(PYXIS_TUN_REJECTED);
        return true;
    }
    int approve_offer(uint64_t generation, int fd, bool test_pipe = false) {
        std::lock_guard<std::mutex> lock(offer_mutex);
        if (halted || draft.state != PYXIS_TUN_REVIEW || draft.generation != generation)
            return PYXIS_INVALID_STATE;
        if (std::chrono::steady_clock::now() >= review_deadline) {
            finish_locked(PYXIS_TUN_TIMED_OUT);
            return PYXIS_INVALID_STATE;
        }
#if defined(__linux__) || defined(PYXIS_OVPN_PHONE)
        int duplicate;
        do { duplicate = ::fcntl(fd, F_DUPFD_CLOEXEC, 0); } while (duplicate < 0 && errno == EINTR);
        if (duplicate < 0) return errno == EBADF ? PYXIS_INVALID_ARGUMENT : PYXIS_ENGINE_ERROR;
        openvpn::ScopedFD candidate(duplicate);
#ifdef PYXIS_OVPN_TEST_TRANSPORT
        if (test_pipe) {
            struct stat info{};
            if (::fstat(candidate(), &info) < 0 || !S_ISFIFO(info.st_mode)) return PYXIS_UNSUPPORTED;
        } else
#else
        (void)test_pipe;
#endif
#if defined(PYXIS_OVPN_PHONE)
        if (!phone_packet_socket(candidate())) return PYXIS_UNSUPPORTED;
#else
        {
            struct ifreq info{};
            const int flags = ::fcntl(candidate(), F_GETFL);
            if (flags < 0 || (flags & O_ACCMODE) != O_RDWR
                || ::ioctl(candidate(), TUNGETIFF, &info) < 0
                || static_cast<unsigned short>(info.ifr_flags) != (IFF_TUN | IFF_NO_PI)
                || !linux_tun::raw_ip_device(candidate(), info))
                return PYXIS_UNSUPPORTED;
        }
#endif
        if (std::chrono::steady_clock::now() >= review_deadline) {
            finish_locked(PYXIS_TUN_TIMED_OUT);
            return PYXIS_INVALID_STATE;
        }
        pending_fd = std::move(candidate);
        draft.state = PYXIS_TUN_APPROVED;
        offer_changed.notify_all();
        return PYXIS_OK;
#elif defined(__APPLE__)
        (void)test_pipe;
        int duplicate;
        do { duplicate = ::fcntl(fd, F_DUPFD_CLOEXEC, 0); } while (duplicate < 0 && errno == EINTR);
        if (duplicate < 0) return errno == EBADF ? PYXIS_INVALID_ARGUMENT : PYXIS_ENGINE_ERROR;
        openvpn::ScopedFD candidate(duplicate);
        if (!utun_device(candidate())) return PYXIS_UNSUPPORTED;
        if (std::chrono::steady_clock::now() >= review_deadline) {
            finish_locked(PYXIS_TUN_TIMED_OUT);
            return PYXIS_INVALID_STATE;
        }
        pending_fd = std::move(candidate);
        draft.state = PYXIS_TUN_APPROVED;
        offer_changed.notify_all();
        return PYXIS_OK;
#else
        (void)fd; (void)test_pipe;
        return PYXIS_UNSUPPORTED;
#endif
    }
    int approve_wintun(uint64_t generation, const pyxis_wintun_io &io) {
#if defined(_WIN32)
        if (io.size != sizeof(pyxis_wintun_io) || io.reserved || !io.session || !io.receive || !io.release
            || !io.allocate || !io.send || !io.read_wait_event) return PYXIS_INVALID_ARGUMENT;
        std::lock_guard<std::mutex> lock(offer_mutex);
        if (halted || draft.state != PYXIS_TUN_REVIEW || draft.generation != generation)
            return PYXIS_INVALID_STATE;
        if (std::chrono::steady_clock::now() >= review_deadline) {
            finish_locked(PYXIS_TUN_TIMED_OUT);
            return PYXIS_INVALID_STATE;
        }
        pending_io = io;
        draft.state = PYXIS_TUN_APPROVED;
        offer_changed.notify_all();
        return PYXIS_OK;
#else
        (void)generation; (void)io;
        return PYXIS_UNSUPPORTED;
#endif
    }
    void cancel_offer() {
        std::lock_guard<std::mutex> lock(offer_mutex);
        halted = true;
        finish_locked(PYXIS_TUN_CANCELLED);
    }
    void close_offer() {
        std::lock_guard<std::mutex> lock(offer_mutex);
        if (draft.state == PYXIS_TUN_BUILDING || draft.state == PYXIS_TUN_REVIEW
            || draft.state == PYXIS_TUN_APPROVED || draft.state == PYXIS_TUN_HANDED_OFF)
            finish_locked(PYXIS_TUN_CLOSED);
    }
    bool tun_builder_new() override {
        std::lock_guard<std::mutex> lock(offer_mutex);
        if (halted) return false;
        if (draft.state == PYXIS_TUN_BUILDING || draft.state == PYXIS_TUN_REVIEW
            || draft.state == PYXIS_TUN_APPROVED || draft.state == PYXIS_TUN_HANDED_OFF) return fail(PYXIS_TUN_BAD_ORDER);
        if (draft.generation == std::numeric_limits<uint64_t>::max()) return fail(PYXIS_TUN_LIMIT);
        const auto generation = draft.generation + 1;
        draft = {};
        draft.generation = generation;
        draft.state = PYXIS_TUN_BUILDING;
        draft.route_metric = -1;
        // Core calls set_mtu only for a configured or pushed tun-mtu; otherwise
        // the device keeps the kernel default, which is Core's TUN_MTU_DEFAULT.
        draft.mtu = 1500;
        fields = Mtu;
        return true;
    }
    bool tun_builder_set_layer(int layer) override {
        return edit([&] { if (layer != 3) return fail(PYXIS_TUN_UNSUPPORTED); fields |= Layer; return true; });
    }
    bool tun_builder_set_mtu(int mtu) override {
        return edit([&] { if (mtu < 576 || mtu > 9000) return fail(PYXIS_TUN_BAD_VALUE); draft.mtu = mtu; fields |= Mtu; return true; });
    }
    bool tun_builder_set_remote_address(const std::string &value, bool ipv6) override {
        return edit([&] { draft.remote = address(value, ipv6); fields |= Remote; return true; });
    }
    bool tun_builder_add_address(const std::string &value, int prefix, const std::string &gateway, bool ipv6, bool net30) override {
        return edit([&] {
            if (!valid_prefix(prefix, ipv6) || (net30 && (ipv6 || prefix != 30))) return fail(PYXIS_TUN_BAD_VALUE);
            if (draft.address_count == PYXIS_TUN_MAX_ADDRESSES) return fail(PYXIS_TUN_LIMIT);
            const auto local = address(value, ipv6);
            for (uint32_t i = 0; i < draft.address_count; ++i)
                if (draft.addresses[i].local.family == local.family) return fail(PYXIS_TUN_BAD_VALUE);
            draft.addresses[draft.address_count++] = {local, static_cast<uint32_t>(prefix), gateway.empty() ? pyxis_ip{} : address(gateway, ipv6), static_cast<uint32_t>(net30)};
            return true;
        });
    }
    bool tun_builder_set_route_metric_default(int metric) override {
        return edit([&] { if (metric < -1 || metric > 1000000) return fail(PYXIS_TUN_BAD_VALUE); draft.route_metric = metric; return true; });
    }
    bool tun_builder_add_route(const std::string &value, int prefix, int metric, bool ipv6) override { return route(value, prefix, metric, ipv6, false); }
    bool tun_builder_exclude_route(const std::string &value, int prefix, int metric, bool ipv6) override { return route(value, prefix, metric, ipv6, true); }
    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned flags) override {
        return edit([&] { draft.redirect_ipv4 = ipv4; draft.redirect_ipv6 = ipv6; draft.redirect_flags = flags; return true; });
    }
    bool tun_builder_set_allow_family(int family, bool allow) override {
        return edit([&] {
            if (family == AF_INET) { draft.allow_ipv4 = allow; fields |= Families4; }
            else if (family == AF_INET6) { draft.allow_ipv6 = allow; fields |= Families6; }
            else return fail(PYXIS_TUN_BAD_VALUE);
            return true;
        });
    }
    bool tun_builder_set_allow_local_dns(bool allow) override {
        return edit([&] { draft.allow_local_dns = allow; fields |= LocalDns; return true; });
    }
    // A domain the server names as its own, reported to the controller and
    // never applied here: the controller shows it and sends its names through
    // the tunnel. Beyond the limit, repeated or too long for a name, it is left out.
    void add_domain(const std::string &name) {
        if (draft.domain_count == PYXIS_TUN_MAX_DOMAINS || name.empty() || name.size() >= PYXIS_TUN_DOMAIN_SIZE
            || name.find('\0') != std::string::npos) return;
        for (uint32_t i = 0; i < draft.domain_count; ++i)
            if (name == draft.domains[i]) return;
        std::memcpy(draft.domains[draft.domain_count++], name.c_str(), name.size() + 1);
    }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &options) override {
        return edit([&] {
            // On Linux Core passes dhcp-option DOMAIN/DOMAIN-SEARCH as a server's
            // split domains (dhcpSearchDomainsAsSplitDomains); `dns search-domains`
            // and other platforms use the global list. Both name the VPN's own names.
            for (const auto &domain : options.search_domains) add_domain(domain.to_string());
            for (const auto &[priority, server] : options.servers) {
                if (!server.sni.empty()
                    || server.dnssec != openvpn::DnsServer::Security::Unset
                    || (server.transport != openvpn::DnsServer::Transport::Unset && server.transport != openvpn::DnsServer::Transport::Plain)) return fail(PYXIS_TUN_UNSUPPORTED);
                for (const auto &domain : server.domains) add_domain(domain.to_string());
                for (const auto &resolver : server.addresses) {
                    if (resolver.port != 0 && resolver.port != 53) return fail(PYXIS_TUN_UNSUPPORTED);
                    if (draft.dns_count == PYXIS_TUN_MAX_DNS) return fail(PYXIS_TUN_LIMIT);
                    const auto parsed = openvpn::IP::Addr::from_string(resolver.address);
                    draft.dns[draft.dns_count++] = {address(resolver.address, parsed.version() == openvpn::IP::Addr::V6), priority};
                }
            }
            return true;
        });
    }
    bool tun_builder_set_session_name(const std::string &) override { return edit([] { return true; }); }
    bool tun_builder_add_proxy_bypass(const std::string &) override { return unsupported(); }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return unsupported(); }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return unsupported(); }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return unsupported(); }
    bool tun_builder_add_wins_server(const std::string &) override { return unsupported(); }
    std::vector<std::string> tun_builder_get_local_networks(bool) override { unsupported(); return {}; }
    bool tun_builder_persist() override { return false; }
    void tun_builder_establish_lite() override { close_offer(); }
    void tun_builder_teardown(bool) override { close_offer(); }
    // Seal the proposal and wait for the host's decision. True means the
    // host approved this generation; the caller hands off under the lock.
    bool await_review(std::unique_lock<std::mutex> &lock, uint64_t &generation) {
        if (draft.state != PYXIS_TUN_BUILDING) return false;
        if (fields != (Layer | Mtu | Remote | Families4 | Families6 | LocalDns) || !draft.address_count) {
            fail(PYXIS_TUN_BAD_VALUE);
            return false;
        }
        for (uint32_t i = 0; i < draft.address_count; ++i)
            if (draft.addresses[i].local.family == 6 && draft.mtu < 1280) { fail(PYXIS_TUN_BAD_VALUE); return false; }
        draft.state = PYXIS_TUN_REVIEW;
        review_deadline = std::chrono::steady_clock::now() + review_timeout;
        generation = draft.generation;
        const auto current = generation;
        if (!offer_changed.wait_until(lock, review_deadline, [&] { return draft.generation != current || draft.state != PYXIS_TUN_REVIEW; }))
            finish_locked(PYXIS_TUN_TIMED_OUT);
#ifdef PYXIS_OVPN_TEST_TRANSPORT
        if (draft.state == PYXIS_TUN_APPROVED) {
            lock.unlock();
            test_before_handoff();
            lock.lock();
        }
#endif
        return !halted && draft.generation == generation && draft.state == PYXIS_TUN_APPROVED;
    }
    int tun_builder_establish() override {
        std::unique_lock<std::mutex> lock(offer_mutex);
        uint64_t generation = 0;
        if (!await_review(lock, generation)) return -1;
#if defined(PYXIS_OVPN_TUN_FD)
#if defined(PYXIS_OVPN_PHONE)
        if (core_retains_tun) {
            retained_fd = std::move(pending_fd);
            finish_locked(PYXIS_TUN_HANDED_OFF);
            return retained_fd();
        }
#endif
        const int fd = pending_fd.release();
        finish_locked(PYXIS_TUN_HANDED_OFF);
        return fd;
#else
        finish_locked(PYXIS_TUN_CLOSED);
        return -1;
#endif
    }
#if defined(_WIN32)
    // The Windows counterpart of tun_builder_establish: the approved session.
    bool establish_wintun(pyxis_wintun_io &out) {
        out = {};
        std::unique_lock<std::mutex> lock(offer_mutex);
        uint64_t generation = 0;
        if (!await_review(lock, generation)) return false;
        out = pending_io;
        finish_locked(PYXIS_TUN_HANDED_OFF);
        return true;
    }
#endif
};
