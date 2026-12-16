#pragma once
// Windows TUN for Core through OPENVPN_EXTERNAL_TUN_FACTORY. UNVERIFIED on
// Windows: built by CI, not yet run against a server (docs/windows.md).
//
// Core negotiates through the same TunBuilder callbacks as on Linux, so the
// host reviews one sealed mvp_tun_offer. The host creates and configures the
// Wintun adapter (addresses, MTU, routes, DNS, WFP permit) and approves a
// started session; this client only moves packets. It never loads wintun.dll,
// never ends the session and never touches routing, DNS or the firewall.
#if defined(_WIN32)
#include "adapter.h"
#include "tun_negotiation.hpp"
#include <openvpn/tun/client/tunbase.hpp>
#include <openvpn/tun/client/tunprop.hpp>
#include <openvpn/tun/extern/config.hpp>
#include <cstring>

namespace mastervpn {

class WintunClient : public openvpn::TunClient {
    openvpn_io::io_context &io_context_;
    openvpn::TunClientParent &parent_;
    NegotiatingClient &builder_;
    const openvpn::ExternalTun::Config config_;
    openvpn::TunProp::State::Ptr state_{new openvpn::TunProp::State()};
    mvp_wintun_io io_{};
    std::unique_ptr<openvpn_io::windows::object_handle> wait_;
    bool halt_ = false;
    // Packets per reactor turn, so a busy tunnel cannot starve the transport.
    static constexpr int batch = 64;

    void fail(openvpn::Error::Type type, const char *text) {
        if (halt_) return;
        stop();
        parent_.tun_error(type, text);
    }
    void arm() {
        if (halt_) return;
        wait_->async_wait([self = Ptr(this)](const openvpn_io::error_code &error) {
            OPENVPN_ASYNC_HANDLER;
            if (!error) self->drain();
            else if (error != openvpn_io::error::operation_aborted)
                self->fail(openvpn::Error::TUN_READ_ERROR, "Wintun wait failed");
        });
    }
    // Wintun requires draining until ERROR_NO_MORE_ITEMS before waiting again.
    void drain() {
        for (int i = 0; i < batch && !halt_; ++i) {
            uint32_t size = 0;
            const uint8_t *packet = io_.receive(io_.session, &size);
            if (!packet) {
                const DWORD error = ::GetLastError();
                if (error == ERROR_NO_MORE_ITEMS) arm();
                else fail(openvpn::Error::TUN_READ_ERROR, "Wintun receive failed");
                return;
            }
            openvpn::BufferAllocated buffer;
            const auto &context = (*config_.frame)[openvpn::Frame::READ_TUN];
            context.prepare(buffer);
            const bool fits = size && size <= context.remaining_payload(buffer);
            if (fits) {
                std::memcpy(buffer.data(), packet, size);
                buffer.set_size(size);
            }
            io_.release(io_.session, packet);
            if (!fits) continue; // Larger than the negotiated frame: drop, as a TUN read would truncate.
            if (config_.stats) {
                config_.stats->inc_stat(openvpn::SessionStats::TUN_BYTES_IN, size);
                config_.stats->inc_stat(openvpn::SessionStats::TUN_PACKETS_IN, 1);
            }
            parent_.tun_recv(buffer);
        }
        if (!halt_) openvpn_io::post(io_context_, [self = Ptr(this)] {
            OPENVPN_ASYNC_HANDLER;
            self->drain();
        });
    }

public:
    typedef openvpn::RCPtr<WintunClient> Ptr;
    WintunClient(openvpn_io::io_context &io_context, openvpn::TunClientParent &parent,
                 NegotiatingClient &builder, const openvpn::ExternalTun::Config &config)
        : io_context_(io_context), parent_(parent), builder_(builder), config_(config) {}
    ~WintunClient() override { stop(); }

    void tun_start(const openvpn::OptionList &options, openvpn::TransportClient &transport,
                   openvpn::CryptoDCSettings &) override {
        if (halt_ || wait_) return;
        try {
            if (!builder_.tun_builder_new()) throw openvpn::Exception("tun_builder_new failed");
            parent_.tun_pre_tun_config();
            openvpn::TunProp::configure_builder(&builder_, state_.get(), config_.stats.get(),
                transport.server_endpoint_addr(), config_.tun_prop, options, nullptr, false);
            mvp_wintun_io io{};
            if (!builder_.establish_wintun(io)) {
                parent_.tun_error(openvpn::Error::TUN_IFACE_CREATE, "Tunnel settings not approved");
                return;
            }
            io_ = io;
            // The session owns its event; asio closes what it holds, so give it a copy.
            HANDLE duplicate = nullptr;
            if (!::DuplicateHandle(::GetCurrentProcess(), io_.read_wait_event(io_.session),
                    ::GetCurrentProcess(), &duplicate, SYNCHRONIZE, FALSE, 0))
                throw openvpn::Exception("Wintun read event unavailable");
            wait_.reset(new openvpn_io::windows::object_handle(io_context_, duplicate));
            parent_.tun_connected();
            drain();
        } catch (const std::exception &) {
            stop();
            parent_.tun_error(openvpn::Error::TUN_SETUP_FAILED, "Wintun setup failed");
        }
    }
    bool tun_send(openvpn::BufferAllocated &buffer) override {
        if (halt_ || !wait_) return false;
        const size_t size = buffer.size();
        if (!size || size > 0xFFFF) return false;
        uint8_t *packet = io_.allocate(io_.session, static_cast<uint32_t>(size));
        if (!packet) return false; // Ring full or adapter going away: drop this packet.
        std::memcpy(packet, buffer.c_data(), size);
        io_.send(io_.session, packet);
        if (config_.stats) {
            config_.stats->inc_stat(openvpn::SessionStats::TUN_BYTES_OUT, size);
            config_.stats->inc_stat(openvpn::SessionStats::TUN_PACKETS_OUT, 1);
        }
        return true;
    }
    std::string tun_name() const override { return "wintun"; }
    std::string vpn_ip4() const override {
        return state_->vpn_ip4_addr.specified() ? state_->vpn_ip4_addr.to_string() : std::string();
    }
    std::string vpn_ip6() const override {
        return state_->vpn_ip6_addr.specified() ? state_->vpn_ip6_addr.to_string() : std::string();
    }
    std::string vpn_gw4() const override {
        return state_->vpn_ip4_gw.specified() ? state_->vpn_ip4_gw.to_string() : std::string();
    }
    std::string vpn_gw6() const override {
        return state_->vpn_ip6_gw.specified() ? state_->vpn_ip6_gw.to_string() : std::string();
    }
    int vpn_mtu() const override { return state_->mtu; }
    void set_disconnect() override {}
    // Stops packet I/O only. The host ends the session after joining the engine.
    void stop() override {
        if (halt_) return;
        halt_ = true;
        if (wait_) {
            openvpn_io::error_code ignored;
            wait_->cancel(ignored);
            wait_->close(ignored);
        }
    }
};

class WintunFactory : public openvpn::TunClientFactory {
    NegotiatingClient &builder_;
    const openvpn::ExternalTun::Config config_;
public:
    WintunFactory(NegotiatingClient &builder, const openvpn::ExternalTun::Config &config)
        : builder_(builder), config_(config) {}
    openvpn::TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io_context,
                                               openvpn::TunClientParent &parent,
                                               openvpn::TransportClient *) override {
        return new WintunClient(io_context, parent, builder_, config_);
    }
    bool supports_epoch_data() override { return true; }
};

} // namespace mastervpn
#endif
