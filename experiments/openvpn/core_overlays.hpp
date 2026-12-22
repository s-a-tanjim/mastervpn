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

#ifndef MASTERVPN_OVERLAYS
#error "The target does not use the OpenVPN Core overlays (use_core_overlay)"
#endif
#if !defined(MASTERVPN_OVERLAY_CLIPROTO) || MASTERVPN_OVERLAY_CLIPROTO != MASTERVPN_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: client/cliproto.hpp"
#endif
#if !defined(MASTERVPN_OVERLAY_CLICREDS) || MASTERVPN_OVERLAY_CLICREDS != MASTERVPN_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: client/clicreds.hpp"
#endif
#if !defined(MASTERVPN_OVERLAY_UNICODE) || MASTERVPN_OVERLAY_UNICODE != MASTERVPN_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: common/unicode.hpp"
#endif
#if !defined(MASTERVPN_OVERLAY_HTTPCLI) || MASTERVPN_OVERLAY_HTTPCLI != MASTERVPN_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: transport/client/httpcli.hpp"
#endif
#if !defined(MASTERVPN_OVERLAY_REPLY) || MASTERVPN_OVERLAY_REPLY != MASTERVPN_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: http/reply.hpp"
#endif
#if !defined(MASTERVPN_OVERLAY_HWADDR) || MASTERVPN_OVERLAY_HWADDR != MASTERVPN_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: netconf/hwaddr.hpp"
#endif
#if !defined(MASTERVPN_OVERLAY_PROTO) || MASTERVPN_OVERLAY_PROTO != MASTERVPN_OVERLAYS
#error "Stale or unpatched OpenVPN Core header: ssl/proto.hpp"
#endif
