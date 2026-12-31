#pragma once
#include "auth_exchange.hpp"

// The server's request for a web sign-in: what AUTH_PENDING and the INFO
// message after it say. Access is serialized by the owning handle's mutex.
class SignIn {
    pyxis_sign_in offer{};

    static bool starts_with(const std::string &text, const char *prefix) {
        return text.compare(0, std::strlen(prefix), prefix) == 0;
    }
public:
    // One comma-separated keyword list, such as "timeout 60". 0 when absent or
    // not a plain number; longer than a day says no more than a day.
    static uint32_t timeout(const std::string &keywords) {
        static const std::string name = "timeout ";
        constexpr uint32_t day = 86400;
        for (size_t start = 0; start < keywords.size();) {
            const auto end = std::min(keywords.find(',', start), keywords.size());
            if (keywords.compare(start, name.size(), name) == 0) {
                uint32_t value = 0;
                size_t at = start + name.size();
                if (at == end) return 0;
                for (; at < end; ++at) {
                    if (keywords[at] < '0' || keywords[at] > '9') return 0;
                    value = std::min(value * 10 + static_cast<uint32_t>(keywords[at] - '0'), day);
                }
                return value;
            }
            start = end + 1;
        }
        return 0;
    }
    SignIn() = default;
    SignIn(const SignIn &) = delete;
    SignIn &operator=(const SignIn &) = delete;
    ~SignIn() { clear(); }

    void clear() { OPENSSL_cleanse(&offer, sizeof(offer)); }
    void begin(const std::string &keywords) {
        clear();
        offer.state = PYXIS_SIGN_IN_PENDING;
        offer.timeout_seconds = timeout(keywords);
    }
    // The first request stands: a later one cannot replace the page the user
    // is looking at. Other INFO messages are none.
    void request(const std::string &text) {
        if (offer.state != PYXIS_SIGN_IN_PENDING
            || !(starts_with(text, "WEB_AUTH:") || starts_with(text, "OPEN_URL:") || starts_with(text, "CR_TEXT:"))) return;
        if (!AuthExchange::safe_text(text, PYXIS_SIGN_IN_MAX_TEXT)) {
            offer.state = PYXIS_SIGN_IN_REFUSED;
            return;
        }
        offer.state = PYXIS_SIGN_IN_REQUESTED;
        offer.length = static_cast<uint32_t>(text.size());
        std::memcpy(offer.text, text.data(), text.size());
    }
    pyxis_sign_in read() const { return offer; }
};
