#pragma once
// Stops the build unless every Core header patched by core_overlay.cmake is the
// copy that file writes now. Include after Core in each source that uses it.
#include <openvpn/client/clicreds.hpp>
#include <openvpn/client/cliproto.hpp>
#include <openvpn/common/unicode.hpp>
#include <openvpn/http/reply.hpp>
#include <openvpn/netconf/hwaddr.hpp>
#include <openvpn/ssl/proto.hpp>
#include <openvpn/transport/client/httpcli.hpp>

#ifndef PYXIS_OVERLAYS
#error "The target does not use the OpenVPN Core overlays (use_core_overlay)"
#endif
#if !defined(PYXIS_OVERLAY_CLIPROTO) || PYXIS_OVERLAY_CLIPROTO != PYXIS_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: client/cliproto.hpp"
#endif
#if !defined(PYXIS_OVERLAY_CLICREDS) || PYXIS_OVERLAY_CLICREDS != PYXIS_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: client/clicreds.hpp"
#endif
#if !defined(PYXIS_OVERLAY_UNICODE) || PYXIS_OVERLAY_UNICODE != PYXIS_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: common/unicode.hpp"
#endif
#if !defined(PYXIS_OVERLAY_HTTPCLI) || PYXIS_OVERLAY_HTTPCLI != PYXIS_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: transport/client/httpcli.hpp"
#endif
#if !defined(PYXIS_OVERLAY_REPLY) || PYXIS_OVERLAY_REPLY != PYXIS_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: http/reply.hpp"
#endif
#if !defined(PYXIS_OVERLAY_HWADDR) || PYXIS_OVERLAY_HWADDR != PYXIS_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: netconf/hwaddr.hpp"
#endif
#if !defined(PYXIS_OVERLAY_PROTO) || PYXIS_OVERLAY_PROTO != PYXIS_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: ssl/proto.hpp"
#endif
