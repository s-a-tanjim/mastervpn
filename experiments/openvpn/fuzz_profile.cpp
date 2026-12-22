#include "adapter.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {
// Keep invariants active in optimized fuzz builds too.
void require(bool condition) { if (!condition) std::abort(); }
}

// Only valid borrowed buffers enter the C ABI. This target never starts a worker,
// resolves a hostname, or approves a socket/TUN; every accepted handle is destroyed.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 256 * 1024 + 1) return 0;
    require(mvp_ovpn_abi_version() == 15);
    mvp_ovpn *client = nullptr;
    mvp_profile_info info;
    std::memset(&info, 0xff, sizeof(info));
    int result;
    {
        std::vector<uint8_t> borrowed(size);
        if (size) std::memcpy(borrowed.data(), data, size);
        result = mvp_ovpn_create(borrowed.data(), size, size & MVP_CREATE_WEB_SIGN_IN, &info, &client);
        std::fill(borrowed.begin(), borrowed.end(), 0);
    } // Subsequent calls must work after the caller's profile storage is released.
    if (result != MVP_OK) {
        require(result == MVP_INVALID_ARGUMENT || result == MVP_INVALID_PROFILE
                || result == MVP_UNSUPPORTED || result == MVP_ENGINE_ERROR);
        require(!client && !info.requires_password && !info.static_challenge && !info.challenge_echo);
        return 0;
    }
    require(client && info.requires_password <= 1 && info.static_challenge <= 1 && info.challenge_echo <= 1);
    mvp_snapshot snapshot;
    require(mvp_ovpn_snapshot(client, &snapshot) == MVP_OK);
    require(snapshot.phase == MVP_READY && !snapshot.connected && !snapshot.stats_available
            && !snapshot.event_count && !snapshot.tun_bytes_in && !snapshot.tun_bytes_out
            && !snapshot.transport_bytes_in && !snapshot.transport_bytes_out);
    mvp_auth_offer auth;
    require(mvp_ovpn_auth_read(client, &auth) == MVP_OK);
    require(auth.prompt_length <= MVP_AUTH_MAX_PROMPT);
    require(auth.state == (info.static_challenge ? MVP_AUTH_STATIC : MVP_AUTH_NONE));
    require(info.static_challenge ? (auth.generation && auth.prompt_length && auth.echo == info.challenge_echo)
                                  : (!auth.generation && !auth.prompt_length && !auth.echo));
    // Exercise arbitrary bounded credential bytes and the one-use static response.
    // All inputs/corpora must be synthetic; fuzzers can persist failing inputs.
    const size_t length = std::min(size, size_t{4097});
    const auto *response = info.static_challenge ? data : nullptr;
    const size_t response_length = info.static_challenge ? length : 0;
    result = mvp_ovpn_credentials(client, data, length, data, length, response, response_length);
    require(result == MVP_OK || result == MVP_INVALID_ARGUMENT || result == MVP_ENGINE_ERROR);
    if (result == MVP_OK) {
        require(mvp_ovpn_credentials(client, data, length, data, length, response, response_length) == MVP_INVALID_STATE);
        require(mvp_ovpn_auth_read(client, &auth) == MVP_OK);
        require(auth.state == MVP_AUTH_CONSUMED && !auth.prompt_length);
    }
    require(mvp_ovpn_cancel(client) == MVP_OK);
    require(mvp_ovpn_cancel(client) == MVP_OK);
    require(mvp_ovpn_auth_read(client, &auth) == MVP_OK);
    require(auth.state == MVP_AUTH_CANCELLED && !auth.prompt_length && !auth.echo && !auth.response_required);
    require(mvp_ovpn_snapshot(client, &snapshot) == MVP_OK && !snapshot.connected && !snapshot.stats_available);
    require(mvp_ovpn_destroy(client) == MVP_OK);
    return 0;
}
