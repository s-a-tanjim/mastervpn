#pragma once
#include "adapter.h"
#include <cstring>
#include <limits>
#include <string>
#include <openssl/crypto.h>
#include <openvpn/auth/cr.hpp>
#include <openvpn/common/unicode.hpp>

// Access is serialized by the owning handle's mutex. Cookies never cross the ABI.
class AuthExchange {
    pyxis_auth_offer offer{};
    std::string cookie;
    bool cancelled = false;

    void erase() {
        if (!cookie.empty()) OPENSSL_cleanse(cookie.data(), cookie.size());
        cookie.clear();
        const auto generation = offer.generation;
        OPENSSL_cleanse(&offer, sizeof(offer));
        offer.generation = generation;
    }
    bool next(uint32_t state) {
        if (cancelled) return false;
        erase();
        if (offer.generation == std::numeric_limits<uint64_t>::max()) {
            offer.state = PYXIS_AUTH_INVALID;
            return false;
        }
        ++offer.generation;
        offer.state = state;
        return true;
    }
    void prompt(const std::string &text, bool echo, bool required) {
        offer.prompt_length = static_cast<uint32_t>(text.size());
        std::memcpy(offer.prompt, text.data(), text.size());
        offer.echo = echo;
        offer.response_required = required;
    }
public:
    AuthExchange() = default;
    AuthExchange(const AuthExchange &) = delete;
    AuthExchange &operator=(const AuthExchange &) = delete;
    ~AuthExchange() { erase(); }

    static bool safe_text(const std::string &text, size_t limit) {
        if (text.empty() || text.size() > limit
            || !openvpn::Unicode::is_valid_utf8(text, openvpn::Unicode::UTF8_NO_CTRL)) return false;
        // Core checks ASCII controls. Also reject C1 controls, Unicode line
        // separators, and directional formatting controls before any UI handoff.
        for (size_t i = 0; i < text.size(); ++i) {
            const auto c = static_cast<unsigned char>(text[i]);
            if (c == 0xd8 && i + 1 < text.size() && static_cast<unsigned char>(text[i + 1]) == 0x9c) return false;
            if (c == 0xc2 && i + 1 < text.size()) {
                const auto next = static_cast<unsigned char>(text[i + 1]);
                if (next >= 0x80 && next <= 0x9f) return false;
            }
            if (c == 0xe2 && i + 2 < text.size()) {
                const auto middle = static_cast<unsigned char>(text[i + 1]);
                const auto last = static_cast<unsigned char>(text[i + 2]);
                if ((middle == 0x80 && ((last >= 0xa8 && last <= 0xae) || last == 0x8e || last == 0x8f))
                    || (middle == 0x81 && last >= 0xa6 && last <= 0xa9)) return false;
            }
        }
        return true;
    }
    static bool valid_cookie(const std::string &value) noexcept {
        try {
            if (value.empty() || value.size() > 4096 || value.find('\0') != std::string::npos
                || value.compare(0, 5, "CRV1:") != 0) return false;
            const auto flags_end = value.find(':', 5);
            if (flags_end == std::string::npos) return false;
            const auto flags = value.substr(5, flags_end - 5);
            if (flags != "" && flags != "E" && flags != "R" && flags != "E,R" && flags != "R,E") return false;
            const openvpn::ChallengeResponse parsed(value);
            const auto &id = parsed.get_state_id();
            if (id.empty() || id.size() > 256) return false;
            for (const unsigned char c : id) if (c <= 32 || c >= 127 || c == ':') return false;
            return safe_text(parsed.get_username(), 255) && safe_text(parsed.get_challenge_text(), PYXIS_AUTH_MAX_PROMPT);
        } catch (...) { return false; }
    }
    bool set_static(const std::string &text, bool echo) {
        if (!next(PYXIS_AUTH_INVALID) || !safe_text(text, PYXIS_AUTH_MAX_PROMPT)) return false;
        offer.state = PYXIS_AUTH_STATIC;
        prompt(text, echo, true);
        return true;
    }
    bool set_dynamic(const std::string &value) noexcept {
        if (!next(PYXIS_AUTH_INVALID)) return false;
        try {
            if (!valid_cookie(value)) return false;
            const openvpn::ChallengeResponse parsed(value);
            cookie = value;
            offer.state = PYXIS_AUTH_DYNAMIC;
            prompt(parsed.get_challenge_text(), parsed.get_echo(), parsed.get_response_required());
            return true;
        } catch (...) {
            erase();
            offer.state = PYXIS_AUTH_INVALID;
            return false;
        }
    }
    void waiting() { (void)next(PYXIS_AUTH_WAITING); }
    void failed() { if (!cancelled) { erase(); offer.state = PYXIS_AUTH_NONE; } }
    void finish() {
        if (offer.state == PYXIS_AUTH_WAITING || offer.state == PYXIS_AUTH_STATIC) failed();
    }
    void consume() { erase(); offer.state = PYXIS_AUTH_CONSUMED; }
    void cancel() { cancelled = true; erase(); offer.state = PYXIS_AUTH_CANCELLED; }
    pyxis_auth_offer read() const { return offer; }
    uint32_t state() const { return offer.state; }
    bool response_required() const { return offer.response_required != 0; }
    bool pending(uint64_t generation) const {
        return !cancelled && offer.state == PYXIS_AUTH_DYNAMIC && offer.generation == generation;
    }
    const std::string &private_cookie() const { return cookie; }
};
