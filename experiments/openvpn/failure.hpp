#pragma once
#include "adapter.h"
#include <string_view>

namespace mastervpn {
// Exact labels from the pinned Core clievent.hpp/error.hpp. Never inspect info,
// message, exception text, prefixes, or substrings to decide whether retry is safe.
inline uint32_t failure_label(std::string_view name) noexcept {
    if (name == "AUTH_FAILED" || name == "NEED_CREDS" || name == "SESSION_EXPIRED"
        || name == "TLS_AUTH_FAIL" || name == "TLS_CRYPT_META_FAIL") return MVP_FAILURE_AUTHENTICATION;
    if (name == "CERT_VERIFY_FAIL" || name == "SSL_CA_MD_TOO_WEAK" || name == "SSL_CA_KEY_TOO_SMALL"
        || name == "EPKI_CERT_ERROR" || name == "EPKI_ERROR" || name == "EPKI_INVALID_ALIAS"
        || name == "TLS_ALERT_UNKNOWN_CA" || name == "TLS_ALERT_CERTIFICATE_REQUIRED"
        || name == "TLS_ALERT_CERTIFICATE_EXPIRED" || name == "TLS_ALERT_CERTIFICATE_REVOKED"
        || name == "TLS_ALERT_BAD_CERTIFICATE" || name == "TLS_ALERT_UNSUPPORTED_CERTIFICATE") return MVP_FAILURE_CERTIFICATE;
    if (name == "UNSUPPORTED_FEATURE" || name == "UNUSED_OPTIONS" || name == "TLS_VERSION_MIN"
        || name == "TLS_ALERT_PROTOCOL_VERSION" || name == "TLS_SIGALG_DISALLOWED_OR_UNSUPPORTED"
        || name == "SSL_DH_KEY_TOO_SMALL" || name == "COMPRESS_ERROR" || name == "NTLM_MISSING_CRYPTO" || name == "RELAY_ERROR"
        || name == "INACTIVE_TIMEOUT") return MVP_FAILURE_UNSUPPORTED;
    if (name == "PROXY_NEED_CREDS") return MVP_FAILURE_PROXY_AUTHENTICATION;
    if (name == "PROXY_ERROR") return MVP_FAILURE_PROXY_REFUSED;
    if (name == "TUN_ERROR" || name == "TUN_SETUP_FAILED" || name == "TUN_IFACE_CREATE"
        || name == "TUN_IFACE_DISABLED" || name == "TUN_HALT" || name == "SOCKET_PROTECT_ERROR"
        || name == "CLIENT_HALT") return MVP_FAILURE_POLICY;
    if (name == "CONNECTION_TIMEOUT" || name == "HANDSHAKE_TIMEOUT" || name == "KEEPALIVE_TIMEOUT")
        return MVP_FAILURE_PEER_UNREACHABLE;
    if (name == "TRANSPORT_ERROR" || name == "CLIENT_RESTART" || name == "NETWORK_RECV_ERROR"
        || name == "NETWORK_EOF_ERROR" || name == "NETWORK_SEND_ERROR" || name == "NETWORK_UNAVAILABLE"
        || name == "RESOLVE_ERROR") return MVP_FAILURE_TRANSPORT;
    return MVP_FAILURE_NONE;
}

// The filter's own reason (push_policy.hpp) for a server that changes settings.
inline constexpr std::string_view settings_changed = "unsupported PUSH_UPDATE";
// Fixed texts this build puts into Core's proxy transport (core_overlay.cmake),
// compared whole. The proxy's own words never match one, and a VPN server's
// never come with PROXY_ERROR.
inline constexpr std::string_view proxy_unreachable = "MasterVPN proxy unreachable";
inline constexpr std::string_view proxy_no_route = "MasterVPN proxy could not reach the server";

// `refused_push` is what this host refused; empty when the server ended the session.
inline uint32_t failure_event(std::string_view name, std::string_view info, std::string_view refused_push,
    bool waiting_for_proxy) noexcept {
    if (name == "CLIENT_HALT" && refused_push == settings_changed) return MVP_FAILURE_SETTINGS_CHANGED;
    if (name == "PROXY_ERROR" && info == proxy_unreachable) return MVP_FAILURE_PROXY_UNREACHABLE;
    if (name == "PROXY_ERROR" && info == proxy_no_route) return MVP_FAILURE_PEER_UNREACHABLE;
    if (name == "CONNECTION_TIMEOUT" && waiting_for_proxy) return MVP_FAILURE_PROXY_UNREACHABLE;
    return failure_label(name);
}

inline unsigned failure_priority(uint32_t cause) noexcept {
    switch (cause) {
        case MVP_FAILURE_NONE: return 0;
        case MVP_FAILURE_TRANSPORT: case MVP_FAILURE_PEER_UNREACHABLE:
        case MVP_FAILURE_PROXY_UNREACHABLE: return 1;
        case MVP_FAILURE_ENGINE: return 2;
        case MVP_FAILURE_UNSUPPORTED: case MVP_FAILURE_POLICY:
        case MVP_FAILURE_PROXY_REFUSED: case MVP_FAILURE_SETTINGS_CHANGED:
        case MVP_FAILURE_SIGN_IN_TIMEOUT: case MVP_FAILURE_SIGN_IN_ENDED: return 3;
        case MVP_FAILURE_AUTHENTICATION: case MVP_FAILURE_CERTIFICATE:
        case MVP_FAILURE_PROXY_AUTHENTICATION: return 4;
        default: return 5; // Invalid data must never be downgraded to retryable.
    }
}
}
