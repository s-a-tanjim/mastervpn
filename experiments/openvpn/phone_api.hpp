#pragma once
// The phones' part of adapter.h, included by adapter.cpp after struct pyxis_ovpn.
// Desktops have the functions too and refuse them.

extern "C" int pyxis_ovpn_transport_lend(pyxis_ovpn *client, uint64_t generation, int32_t *fd) {
    if (fd) *fd = -1;
    if (!client || !generation || !fd) return PYXIS_INVALID_ARGUMENT;
#if defined(PYXIS_OVPN_PHONE)
    try { return client->transport.lend(generation, *fd); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
#else
    return PYXIS_UNSUPPORTED;
#endif
}
extern "C" int pyxis_ovpn_transport_approve_protected(pyxis_ovpn *client, uint64_t generation) {
    if (!client || !generation) return PYXIS_INVALID_ARGUMENT;
#if defined(PYXIS_OVPN_PHONE)
    try { return client->transport.approve(generation, PhoneTransportSocket::protected_by_host); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
#else
    return PYXIS_UNSUPPORTED;
#endif
}
extern "C" int pyxis_ovpn_tun_approve_packets(pyxis_ovpn *client, uint64_t generation, int32_t fd) {
    if (!client || !generation || fd < 0) return PYXIS_INVALID_ARGUMENT;
#if defined(PYXIS_OVPN_PHONE)
    try { return client->approve_offer(generation, fd); }
    catch (...) { return PYXIS_ENGINE_ERROR; }
#else
    return PYXIS_UNSUPPORTED;
#endif
}
