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
        || name == "SSL_DH_KEY_TOO_SMALL" || name == "COMPRESS_ERROR" || name == "PROXY_ERROR"
        || name == "PROXY_NEED_CREDS" || name == "NTLM_MISSING_CRYPTO" || name == "RELAY_ERROR"
        || name == "INACTIVE_TIMEOUT") return MVP_FAILURE_UNSUPPORTED;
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

inline unsigned failure_priority(uint32_t cause) noexcept {
    switch (cause) {
        case MVP_FAILURE_NONE: return 0;
        case MVP_FAILURE_TRANSPORT: case MVP_FAILURE_PEER_UNREACHABLE: return 1;
        case MVP_FAILURE_ENGINE: return 2;
        case MVP_FAILURE_UNSUPPORTED: case MVP_FAILURE_POLICY: return 3;
        case MVP_FAILURE_AUTHENTICATION: case MVP_FAILURE_CERTIFICATE: return 4;
        default: return 5; // Invalid data must never be downgraded to retryable.
    }
}
}
