#pragma once
// The phones' part of adapter.h, included by adapter.cpp after struct mvp_ovpn.
// Desktops have the functions too and refuse them.

extern "C" int mvp_ovpn_transport_lend(mvp_ovpn *client, uint64_t generation, int32_t *fd) {
    if (fd) *fd = -1;
    if (!client || !generation || !fd) return MVP_INVALID_ARGUMENT;
#if defined(MVP_OVPN_PHONE)
    try { return client->transport.lend(generation, *fd); }
    catch (...) { return MVP_ENGINE_ERROR; }
#else
    return MVP_UNSUPPORTED;
#endif
}
extern "C" int mvp_ovpn_transport_approve_protected(mvp_ovpn *client, uint64_t generation) {
    if (!client || !generation) return MVP_INVALID_ARGUMENT;
#if defined(MVP_OVPN_PHONE)
    try { return client->transport.approve(generation, PhoneTransportSocket::protected_by_host); }
    catch (...) { return MVP_ENGINE_ERROR; }
#else
    return MVP_UNSUPPORTED;
#endif
}
extern "C" int mvp_ovpn_tun_approve_packets(mvp_ovpn *client, uint64_t generation, int32_t fd) {
    if (!client || !generation || fd < 0) return MVP_INVALID_ARGUMENT;
#if defined(MVP_OVPN_PHONE)
    try { return client->approve_offer(generation, fd); }
    catch (...) { return MVP_ENGINE_ERROR; }
#else
    return MVP_UNSUPPORTED;
#endif
}
