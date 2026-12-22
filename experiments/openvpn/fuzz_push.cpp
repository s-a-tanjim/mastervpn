// The filter for the options a server pushes (push_policy.hpp), on its own: no
// session, socket or adapter handle. One message per input line, as several
// control messages reach one session.
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <openvpn/log/logsimple.hpp>
#include <openvpn/common/size.hpp>
#include "core_overlays.hpp"
#include "push_policy.hpp"

namespace {
// Keep invariants active in optimized fuzz builds too.
void require(bool condition) { if (!condition) std::abort(); }

const std::set<std::string> &directives() {
    static const std::set<std::string> names{"topology", "ifconfig", "ifconfig-ipv6", "route-gateway", "route",
        "route-ipv6", "redirect-gateway", "block-outside-dns", "route-metric", "tun-mtu", "dhcp-option", "dns",
        "comp-lzo", "compress", "cipher", "auth", "key-derivation", "protocol-flags", "peer-id", "ping", "ping-restart", "auth-token",
        "auth-token-user", "push-continuation"};
    return names;
}

// What Core will read from an accepted reply holds only the documented options.
void check_accepted(const std::string &message) {
    if (message.compare(0, 5, "PUSH_") != 0) return;
    require(message.compare(0, 11, "PUSH_REPLY,") == 0);
    require(message.size() <= mastervpn::PushPolicy::message_limit);
    openvpn::OptionList::Limits limits("", mastervpn::PushPolicy::total_limit, 64, 16, 0, 64);
    const auto options = openvpn::OptionList::parse_from_csv_static(message.substr(11), &limits);
    require(!options.empty());
    for (const auto &option : options) {
        require(directives().count(option.ref(0)) == 1);
        // Framing only: no compressor.
        if (option.ref(0) == "comp-lzo") require(option.ref(1) == "no");
        if (option.ref(0) == "compress") require(option.ref(1) == "stub" || option.ref(1) == "stub-v2");
    }
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mastervpn::PushPolicy policy;
    const std::string input(reinterpret_cast<const char *>(data), size);
    bool rejected = false;
    for (size_t start = 0; start <= input.size();) {
        const auto end = std::min(input.find('\n', start), input.size());
        const auto message = input.substr(start, end - start);
        start = end + 1;
        if (policy.accept(message)) {
            require(!rejected && policy.refused().empty());
            check_accepted(message);
            continue;
        }
        // Refusal is final, and its reason is fixed text and short words.
        rejected = true;
        const auto &reason = policy.refused();
        require(!reason.empty() && reason.size() <= 128);
        for (const unsigned char ch : reason) require(ch >= 32 && ch < 127 && ch != ',' && ch != '/');
    }
    return 0;
}
