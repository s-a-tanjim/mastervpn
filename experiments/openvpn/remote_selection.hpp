#pragma once
#include "adapter.h"
#include <algorithm>
#include <optional>
#include <vector>

// Parse remotes with Core's own defaults and per-remote overrides. No resolver.
class RemoteSelection {
    struct Candidate {
        pyxis_transport_target target;
        openvpn::ClientAPI::RemoteOverride override;
        uint32_t family;
    };
    std::vector<Candidate> candidates_;
    std::optional<size_t> selected_;
    bool has_names_ = false;
    std::optional<pyxis_transport_target> proxy_;

    static bool hostname(const std::string &host) {
        if (host.empty() || host.size() > 253) return false;
        const size_t end = host.size() - (host.back() == '.');
        size_t start = 0;
        for (size_t i = 0; i <= end; ++i) {
            if (i == end || host[i] == '.') {
                if (i == start || i - start > 63 || host[start] == '-' || host[i - 1] == '-') return false;
                start = i + 1;
            } else {
                const auto c = host[i];
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '-')) return false;
            }
        }
        return true;
    }
    static bool equal(const pyxis_transport_target &a, const pyxis_transport_target &b) {
        return a.remote.family == b.remote.family && a.port == b.port && a.protocol == b.protocol
            && std::equal(a.remote.bytes, a.remote.bytes + 16, b.remote.bytes);
    }
    bool select(size_t index, const pyxis_transport_target &target) {
        auto &candidate = candidates_.at(index);
        auto chosen = candidate.override;
        if (target.remote.family == 4) {
            openvpn_io::ip::address_v4::bytes_type bytes{};
            std::copy_n(target.remote.bytes, bytes.size(), bytes.begin());
            chosen.ip = openvpn_io::ip::address_v4(bytes).to_string();
        } else {
            openvpn_io::ip::address_v6::bytes_type bytes{};
            std::copy_n(target.remote.bytes, bytes.size(), bytes.begin());
            chosen.ip = openvpn_io::ip::address_v6(bytes).to_string();
        }
        chosen.proto = target.protocol == PYXIS_TRANSPORT_UDP
            ? (target.remote.family == 6 ? "udp6" : "udp4")
            : (target.remote.family == 6 ? "tcp6-client" : "tcp4-client");
        candidate.override = std::move(chosen);
        candidate.target = target;
        selected_ = index;
        return true;
    }
public:
    static bool valid(const pyxis_transport_target &target) {
        const auto &ip = target.remote;
        const auto *b = ip.bytes;
        if (!target.port || target.port > 65535
            || (target.protocol != PYXIS_TRANSPORT_TCP && target.protocol != PYXIS_TRANSPORT_UDP)) return false;
        if (ip.family == 4) {
            return std::all_of(b + 4, b + 16, [](uint8_t v) { return !v; })
                && std::any_of(b, b + 4, [](uint8_t v) { return v; })
                && b[0] != 127 && (b[0] < 224 || b[0] > 239)
                && !(b[0] == 169 && b[1] == 254)
                && !std::all_of(b, b + 4, [](uint8_t v) { return v == 255; });
        }
        if (ip.family != 6 || b[0] == 255 || (b[0] == 254 && (b[1] & 192) == 128)) return false;
        const bool leading_zero = std::all_of(b, b + 15, [](uint8_t v) { return !v; });
        const bool mapped = std::all_of(b, b + 10, [](uint8_t v) { return !v; }) && b[10] == 255 && b[11] == 255;
        return !(leading_zero && b[15] <= 1) && !mapped;
    }
    bool load(const openvpn::OptionList &options) {
        openvpn::RemoteList remotes(options, "connection", 0, nullptr, openvpn::RandomAPI::Ptr());
        if (!remotes.size() || remotes.size() > 8) return false;
        for (size_t i = 0; i < remotes.size(); ++i) {
            const auto item = remotes.get_item(i);
            if (item->server_host.find('%') != std::string::npos) return false;
            const auto protocol = item->transport_protocol;
            if (!protocol.is_udp() && !protocol.is_tcp()) return false;
            Candidate candidate{};
            candidate.family = protocol.is_ipv4() ? 4 : protocol.is_ipv6() ? 6 : 0;
            auto &target = candidate.target;
            target.port = openvpn::parse_number_throw<unsigned short>(item->server_port, "remote_port");
            target.protocol = protocol.is_udp() ? PYXIS_TRANSPORT_UDP : PYXIS_TRANSPORT_TCP;
            if (!target.port) return false;
            if (openvpn::IP::Addr::is_valid(item->server_host)) {
                const auto address = openvpn::IP::Addr::from_string(item->server_host);
                target.remote.family = address.is_ipv6() ? 6 : 4;
                address.to_byte_string_variable(target.remote.bytes);
                if (!valid(target) || (candidate.family && candidate.family != target.remote.family)) return false;
            } else {
                if (!hostname(item->server_host)) return false;
                has_names_ = true;
            }
            candidate.override.host = item->server_host;
            candidate.override.port = std::to_string(target.port);
            candidates_.push_back(std::move(candidate));
        }
        return true;
    }
    bool pinned() const { return selected_.has_value(); }
    bool requires_pin() const { return has_names_; }
    bool pin(const pyxis_transport_target &target) {
        if (pinned()) return false;
        for (size_t i = 0; i < candidates_.size(); ++i) {
            if (equal(target, candidates_[i].target)) return select(i, target);
        }
        return false;
    }
    bool pin_resolved(uint32_t index, const pyxis_transport_target &target) {
        if (pinned() || index >= candidates_.size()) return false;
        const auto &candidate = candidates_[index];
        if (candidate.target.remote.family || target.port != candidate.target.port
            || target.protocol != candidate.target.protocol
            || (candidate.family && target.remote.family != candidate.family)) return false;
        return select(index, target);
    }
    // Every connection goes to `proxy`, which looks the server's name up. The
    // override carries no address, so Core keeps the name for the CONNECT line.
    bool pin_proxy(uint32_t index, const pyxis_transport_target &proxy) {
        if (pinned() || index >= candidates_.size() || proxy.protocol != PYXIS_TRANSPORT_TCP
            || candidates_[index].target.protocol != PYXIS_TRANSPORT_TCP) return false;
        candidates_[index].override.proto = "tcp-client";
        proxy_ = proxy;
        selected_ = index;
        return true;
    }
    bool same_selection(const RemoteSelection &other) const {
        if (selected_ != other.selected_ || proxy_.has_value() != other.proxy_.has_value()) return false;
        return pinned() ? equal(target(), other.target()) : !requires_pin() && !other.requires_pin();
    }
    openvpn::ClientAPI::RemoteOverride get() const {
        if (!pinned()) throw std::logic_error("Transport target not selected");
        return candidates_.at(*selected_).override;
    }
    // The one endpoint this computer contacts.
    pyxis_transport_target target() const { if (proxy_) return *proxy_; return candidates_.at(selected_.value()).target; }
};
