#pragma once
#include <charconv>
#include <set>
#include <string>
#include <openvpn/addr/addrpair.hpp>
#include <openvpn/common/base64.hpp>
#include <openvpn/common/options.hpp>

namespace mastervpn {
struct ControlPolicyTest;

// PushPolicy::refused() of the session that just ended on this thread, set
// where cliproto.hpp ends it (core_overlay.cmake) and taken by the adapter with
// the CLIENT_HALT event that follows. The event's own text cannot tell: a
// server's HALT arrives as the same event with whatever text the server chose.
inline thread_local std::string refused_push;

// Owned by one Core protocol session and used only on its reactor thread.
// This is a syntax/capability gate. Rust still authorizes the effective TUN plan.
class PushPolicy {
public:
    static constexpr size_t message_limit = 32 * 1024;
    static constexpr size_t total_limit = 128 * 1024;
    static constexpr size_t chunk_limit = 64;
    static constexpr size_t option_limit = 512;

    bool accept(const std::string &message) noexcept {
        if (rejected) return false;
        // Leave authentication, informational, and other Core controls alone.
        if (message.compare(0, 5, "PUSH_") != 0) return true;
        try {
            if (message.compare(0, 11, "PUSH_REPLY,") == 0) {
                if (reply(message)) return true;
            } else {
                const auto type = message.substr(0, message.find(','));
                // failure.hpp compares the PUSH_UPDATE form of this reason.
                why = word(type) ? "unsupported " + type : "unsupported push message";
            }
        } catch (...) {
            // Parser exceptions can contain server text or tokens. Never forward it.
            why.clear();
        }
        if (why.empty()) why = "malformed reply";
        rejected = true;
        return false;
    }
    // Why the reply was refused, for diagnostics: fixed text and option names
    // only, never values such as addresses, domains or tokens. Empty if accepted.
    const std::string &refused() const noexcept { return why; }

private:
    using Option = openvpn::Option;
    using IP = openvpn::IP::Addr;
    using Pair = openvpn::IP::AddrMaskPair;
    bool rejected = false;
    std::string why;
    bool complete = false;
    bool redirect4 = false, redirect6 = false;
    size_t bytes = 0, chunks = 0, count = 0;
    std::set<std::string> seen;
    std::string topology, ifconfig_local, ifconfig_second;

    static bool number(const std::string &text, unsigned lo, unsigned hi) {
        if (text.empty() || text.size() > 10) return false;
        unsigned value = 0;
        const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
        return result.ec == std::errc() && result.ptr == text.data() + text.size()
            && value >= lo && value <= hi;
    }
    static bool ip(const std::string &text, IP::Version family = IP::UNSPEC) {
        if (text.find('%') != std::string::npos) return false;
        const auto value = IP::from_string(text);
        return family == IP::UNSPEC || value.version() == family;
    }
    static bool prefix(const std::string &text, IP::Version family, bool canonical) {
        const auto slash = text.find('/');
        if (slash == std::string::npos || !ip(text.substr(0, slash), family)
            || !number(text.substr(slash + 1), 0, family == IP::V4 ? 32 : 128)) return false;
        const auto value = Pair::from_string(text);
        return !canonical || value.is_canonical();
    }
    static bool token(const std::string &text) {
        for (const unsigned char ch : text)
            if (ch <= 32 || ch >= 127 || ch == ',' || ch == '\\' || ch == '"' || ch == '\'') return false;
        return !text.empty();
    }
    // One DNS name: dot-separated labels of 1-63 letters, digits, '-' or '_',
    // not starting or ending with '-', at most 253 bytes, no trailing dot.
    static bool domain(const std::string &text) {
        if (text.empty() || text.size() > 253) return false;
        size_t label = 0;
        for (size_t i = 0; i < text.size(); ++i) {
            const unsigned char ch = text[i];
            if (ch == '.') {
                if (!label || text[i - 1] == '-') return false;
                label = 0;
                continue;
            }
            const bool alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
            if ((!alnum && ch != '-' && ch != '_') || (ch == '-' && !label) || ++label > 63) return false;
        }
        return label && text.back() != '-';
    }
    // A word safe to log: an option name or keyword, never an address or name.
    static bool word(const std::string &text) {
        if (text.empty() || text.size() > 32) return false;
        for (const unsigned char ch : text)
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
                || ch == '-' || ch == '_' || ch == '!')) return false;
        return true;
    }
    // Names the option and, for options that take a keyword first, that keyword.
    static std::string describe(const Option &o) {
        if (o.empty() || !word(o.ref(0))) return "unrecognized option";
        std::string text = o.ref(0);
        if (o.size() > 1 && one_of(text, {"dhcp-option", "dns", "redirect-gateway", "topology",
                "protocol-flags", "cipher", "auth", "key-derivation", "push-continuation"}) && word(o.ref(1)))
            text += " " + o.ref(1);
        return text;
    }
    bool refuse(std::string reason) {
        why = std::move(reason);
        return false;
    }
    static bool one_of(const std::string &value, std::initializer_list<const char *> choices) {
        for (const auto *choice : choices) if (value == choice) return true;
        return false;
    }
    static bool flags(const Option &o, std::initializer_list<const char *> choices) {
        std::set<std::string> unique;
        for (size_t i = 1; i < o.size(); ++i)
            if (!one_of(o.ref(i), choices) || !unique.insert(o.ref(i)).second) return false;
        return true;
    }
    static bool allowed(const Option &o) {
        const auto &name = o.ref(0);
        const auto n = o.size();
        if (name == "topology") return n == 2 && one_of(o.ref(1), {"subnet", "net30"});
        // The second value's meaning depends on topology, which may arrive in a
        // later chunk; ifconfig_valid() checks it once the reply is complete.
        if (name == "ifconfig") return n == 3 && ip(o.ref(1), IP::V4) && ip(o.ref(2), IP::V4);
        if (name == "ifconfig-ipv6")
            return n == 3 && prefix(o.ref(1), IP::V6, false) && ip(o.ref(2), IP::V6);
        if (name == "route-gateway") return n == 2 && ip(o.ref(1), IP::V4);
        if (name == "route") {
            if (n < 2 || n > 5 || !ip(o.ref(1), IP::V4)) return false;
            if (n >= 3 && !ip(o.ref(2), IP::V4)) return false;
            const auto value = Pair::from_string(o.ref(1), n >= 3 ? o.ref(2) : "");
            return value.is_canonical() && (n < 4 || o.ref(3) == "vpn_gateway")
                && (n < 5 || number(o.ref(4), 0, 65535));
        }
        if (name == "route-ipv6")
            return n >= 2 && n <= 4 && prefix(o.ref(1), IP::V6, true)
                && (n < 3 || o.ref(2) == "vpn_gateway") && (n < 4 || number(o.ref(3), 0, 65535));
        if (name == "redirect-gateway") return n <= 4 && flags(o, {"def1", "ipv6", "!ipv4"});
        if (name == "block-outside-dns") return n == 1;
        if (name == "route-metric") return n == 2 && number(o.ref(1), 0, 65535);
        if (name == "tun-mtu") return n == 2 && number(o.ref(1), 576, 9000);
        // DOMAIN/DOMAIN-SEARCH name the server's own domains; the controller
        // sends lookups for them through the tunnel (tun_negotiation.hpp).
        if (name == "dhcp-option")
            return n == 3 && ((o.ref(1) == "DNS" && ip(o.ref(2), IP::V4))
                || (o.ref(1) == "DNS6" && ip(o.ref(2), IP::V6))
                || ((o.ref(1) == "DOMAIN" || o.ref(1) == "DOMAIN-SEARCH") && domain(o.ref(2))));
        if (name == "dns") {
            if (n < 5 || n > 12 || o.ref(1) != "server" || !number(o.ref(2), 0, 127)
                || o.ref(3) != "address") return false;
            for (size_t i = 4; i < n; ++i) if (!ip(o.ref(i))) return false;
            return true;
        }
        // Framing without compression. Anything else would switch a compressor on.
        if (name == "comp-lzo") return n == 2 && o.ref(1) == "no";
        if (name == "compress") return n == 2 && one_of(o.ref(1), {"stub", "stub-v2"});
        if (name == "cipher")
            return n == 2 && one_of(o.ref(1), {"AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"});
        if (name == "auth") return n == 2 && one_of(o.ref(1), {"SHA256", "SHA384", "SHA512"});
        if (name == "key-derivation") return n == 2 && o.ref(1) == "tls-ekm";
        if (name == "protocol-flags")
            return n >= 2 && n <= 5 && flags(o, {"cc-exit", "dyn-tls-crypt", "tls-ekm", "aead-epoch"});
        if (name == "peer-id") return n == 2 && number(o.ref(1), 0, 0xFFFFFE);
        if (name == "ping") return n == 2 && number(o.ref(1), 1, 3600);
        // Dropped later when the profile sets its own (adapter.cpp).
        if (name == "ping-restart") return n == 2 && number(o.ref(1), 2, 86400);
        if (name == "auth-token") return n == 2 && o.ref(1).size() <= 256 && token(o.ref(1));
        if (name == "auth-token-user") {
            if (n != 2 || o.ref(1).size() > 340 || !token(o.ref(1))) return false;
            static const openvpn::Base64 codec;
            const auto username = codec.decode(o.ref(1));
            return !username.empty() && username.size() <= 255
                && openvpn::Unicode::is_valid_utf8(username, openvpn::Unicode::UTF8_NO_CTRL);
        }
        return false;
    }
    // Core defaults to net30 without a topology option (tunprop.hpp). There the
    // second value is the peer, which must share the local address's /30; both
    // must be host addresses, which is stricter than Core. Subnet needs a netmask.
    bool ifconfig_valid() const {
        if (topology == "subnet") {
            (void)IP::from_string(ifconfig_second).prefix_len(); // Throws unless contiguous.
            return true;
        }
        const uint32_t local = IP::from_string(ifconfig_local).to_ipv4().to_uint32();
        const uint32_t peer = IP::from_string(ifconfig_second).to_ipv4().to_uint32();
        const auto host = [](uint32_t value) { return (value & 3u) != 0 && (value & 3u) != 3; };
        return local != peer && (local & ~3u) == (peer & ~3u) && host(local) && host(peer);
    }
    bool reply(const std::string &message) {
        if (message.size() > message_limit) return refuse("reply too long");
        for (const unsigned char ch : message) if (ch < 32 || ch >= 127) return refuse("reply not printable ASCII");
        openvpn::OptionList::Limits limits("Invalid server push", total_limit, 64, 16, 0, 64);
        const auto options = openvpn::OptionList::parse_from_csv_static(message.substr(11), &limits);
        if (options.empty() || options.size() > option_limit) return refuse("reply option count");
        // Core permits post-connect token refreshes, but ignores other PUSH_REPLY
        // options then. Only a bounded standalone token refresh may use that path.
        std::set<std::string> refreshed;
        bool continuation = false;
        if (!complete) {
            if (message.size() > total_limit - bytes || ++chunks > chunk_limit
                || options.size() > option_limit - count) return refuse("reply too large");
            bytes += message.size();
            count += options.size();
        }
        for (size_t i = 0; i < options.size(); ++i) {
            const auto &o = options[i];
            if (o.empty() || o.size() > 20) return refuse("option size: " + describe(o));
            for (size_t term = 0; term < o.size(); ++term)
                if (o.ref(term).empty() || o.ref(term).size() > 4096) return refuse("option size: " + describe(o));
            const auto &name = o.ref(0);
            if (complete) {
                if ((name != "auth-token" && name != "auth-token-user")
                    || !refreshed.insert(name).second || !allowed(o)) return refuse("after reply: " + describe(o));
                continue;
            }
            if (name == "push-continuation") {
                if (i + 1 != options.size() || o.size() != 2
                    || !one_of(o.ref(1), {"1", "2"}) || (o.ref(1) == "1" && chunks == 1)) return refuse(describe(o));
                continuation = o.ref(1) == "2";
                continue;
            }
            if (!allowed(o)) return refuse(describe(o));
            const bool multiple = name == "route" || name == "route-ipv6" || name == "dhcp-option" || name == "dns";
            if (!seen.insert(name).second && !multiple) return refuse("repeated " + describe(o));
            if (name == "topology") topology = o.ref(1);
            if (name == "ifconfig") { ifconfig_local = o.ref(1); ifconfig_second = o.ref(2); }
            if (name == "redirect-gateway") {
                redirect4 = true;
                for (size_t flag = 1; flag < o.size(); ++flag) {
                    if (o.ref(flag) == "!ipv4") redirect4 = false;
                    if (o.ref(flag) == "ipv6") redirect6 = true;
                }
            }
        }
        if (complete) return refreshed.count("auth-token") != 0;
        // Core can silently omit routes for an unassigned family and ignore
        // legacy DNS when modern DNS exists. Reject those combinations first.
        if (seen.count("comp-lzo") && seen.count("compress")) return refuse("comp-lzo with compress");
        if (seen.count("dns") && seen.count("dhcp-option")) return refuse("dns with dhcp-option");
        if (!continuation) {
            if (seen.count("auth-token-user") && !seen.count("auth-token")) return refuse("auth-token-user without auth-token");
            if ((seen.count("route") || seen.count("route-gateway") || redirect4) && !seen.count("ifconfig"))
                return refuse("IPv4 routes without ifconfig");
            if ((seen.count("route-ipv6") || redirect6) && !seen.count("ifconfig-ipv6"))
                return refuse("IPv6 routes without ifconfig-ipv6");
            if (seen.count("ifconfig") && !ifconfig_valid()) return refuse("ifconfig for topology " + (word(topology) ? topology : std::string("net30")));
        }
        complete = !continuation;
        return true;
    }
};
} // namespace mastervpn
