# Preserve the verified checkout. Compile reviewed, hash-checked header overlays.
set(core_header "${OPENVPN3_SOURCE_DIR}/openvpn/client/cliproto.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${core_header}")
file(SHA256 "${core_header}" core_header_hash)
if(NOT core_header_hash STREQUAL "9d271b7243f021799087d5924189ae73043ddd324ed342b5822450ba496663d2")
  message(FATAL_ERROR "OpenVPN control policy patch requires the verified 3.11.8 cliproto.hpp")
endif()
file(READ "${core_header}" core_header_text)
string(REPLACE "namespace openvpn::ClientProto {"
  "#include \"push_policy.hpp\"\n\nnamespace openvpn::ClientProto {" core_header_text "${core_header_text}")
set(control_anchor "    void control_recv(BufferPtr &&app_bp) override\n    {\n        const std::string msg = ProtoContext::read_control_string<std::string>(*app_bp);")
set(control_hook [=[
        // MasterVPN: inspect push text before Core ignores or transforms options.
        if (!mastervpn_push_policy.accept(msg))
        {
            // refused() holds option names only; the adapter logs it as the cause.
            transport_error(Error::CLIENT_HALT, "MasterVPN rejected server push: " + mastervpn_push_policy.refused());
            return;
        }
]=])
string(REPLACE "${control_anchor}" "${control_anchor}\n${control_hook}" core_header_text "${core_header_text}")
set(member_anchor "    OptionListContinuation received_options;")
set(policy_member [=[
    ::mastervpn::PushPolicy mastervpn_push_policy;
#ifdef MVP_OVPN_CONTROL_TEST
    friend struct ::mastervpn::ControlPolicyTest;
#endif
]=])
string(REPLACE "${member_anchor}" "${member_anchor}\n${policy_member}" core_header_text "${core_header_text}")
set(core_overlay "${CMAKE_CURRENT_BINARY_DIR}/core-overlay")
file(MAKE_DIRECTORY "${core_overlay}/openvpn/client")
string(REPLACE "creds->get_password(), buf" "creds->take_auth_password(), buf" core_header_text "${core_header_text}")
file(CONFIGURE OUTPUT "${core_overlay}/openvpn/client/cliproto.hpp" CONTENT "${core_header_text}" @ONLY)

set(creds_header "${OPENVPN3_SOURCE_DIR}/openvpn/client/clicreds.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${creds_header}")
file(SHA256 "${creds_header}" creds_header_hash)
if(NOT creds_header_hash STREQUAL "74c69dd455d24977f7bae9715ef0bc835cd7eaa4e49d5e19dd263fc4673297c4")
  message(FATAL_ERROR "OpenVPN authentication patch requires the verified 3.11.8 clicreds.hpp")
endif()
file(READ "${creds_header}" creds_header_text)
string(REPLACE "#include <string>" "#include <string>\n#include <openvpn/error/excode.hpp>" creds_header_text "${creds_header_text}")
set(auth_hook [=[
    // MasterVPN: a fresh TLS authentication must never replay a challenge reply.
    // Transport retransmission uses Core's existing encrypted packet buffers.
    std::string take_auth_password()
    {
        if (mastervpn_response_used && !session_id_defined())
            throw ErrorCode(Error::NEED_CREDS, true, "Fresh challenge response required");
        auto result = get_password();
        if (!response.empty() || dynamic_challenge)
            mastervpn_response_used = true;
        return result;
    }

]=])
string(REPLACE "    std::string get_password() const" "${auth_hook}    std::string get_password() const" creds_header_text "${creds_header_text}")
string(REPLACE "    bool need_user_interaction_ = false;" "    bool need_user_interaction_ = false;\n    bool mastervpn_response_used = false;" creds_header_text "${creds_header_text}")
file(CONFIGURE OUTPUT "${core_overlay}/openvpn/client/clicreds.hpp" CONTENT "${creds_header_text}" @ONLY)

# Upstream utf8_length() clamps a sequence to the whole string, not the bytes left,
# so a multibyte lead near the end of an option reads past the buffer (found by
# openvpn_profile_fuzz). Treat a truncated final sequence as one illegal byte.
set(unicode_header "${OPENVPN3_SOURCE_DIR}/openvpn/common/unicode.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${unicode_header}")
file(SHA256 "${unicode_header}" unicode_header_hash)
if(NOT unicode_header_hash STREQUAL "4e9f4dfceca1e6de1989e847ac27443744ad90d326b4ea6f8d3bb398ed9dded2")
  message(FATAL_ERROR "OpenVPN UTF-8 bounds patch requires the verified 3.11.8 unicode.hpp")
endif()
file(READ "${unicode_header}" unicode_header_text)
set(unicode_anchor [=[
        int len = std::min((int)trailingBytesForUTF8[(unsigned char)str[pos]] + 1,
                           (int)size);
]=])
set(unicode_fix [=[
        // MasterVPN: bound by the bytes remaining, not the whole string.
        int len = (int)trailingBytesForUTF8[(unsigned char)str[pos]] + 1;
        if ((size_t)len > size - pos)
            len = 1;
]=])
string(FIND "${unicode_header_text}" "${unicode_anchor}" unicode_anchor_at)
if(unicode_anchor_at EQUAL -1)
  message(FATAL_ERROR "OpenVPN UTF-8 bounds patch anchor not found")
endif()
string(REPLACE "${unicode_anchor}" "${unicode_fix}" unicode_header_text "${unicode_header_text}")
file(MAKE_DIRECTORY "${core_overlay}/openvpn/common")
file(CONFIGURE OUTPUT "${core_overlay}/openvpn/common/unicode.hpp" CONTENT "${unicode_header_text}" @ONLY)

# HTTP proxy: a reply other than 200 is acted on once its header is complete
# instead of when the proxy closes; NTLM (MD4, DES) is never offered; every
# failure carries a fixed text or Core's own code, never the proxy's words.
set(proxy_header "${OPENVPN3_SOURCE_DIR}/openvpn/transport/client/httpcli.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${proxy_header}")
file(SHA256 "${proxy_header}" proxy_header_hash)
if(NOT proxy_header_hash STREQUAL "b02456586a844e3a7ed34eea76551cc79539874a1db8224675c6c5ccf81f4ac2")
  message(FATAL_ERROR "OpenVPN HTTP proxy patch requires the verified 3.11.8 httpcli.hpp")
endif()
file(READ "${proxy_header}" proxy_header_text)
function(patch_proxy anchor replacement)
  string(FIND "${proxy_header_text}" "${anchor}" anchor_at)
  if(anchor_at EQUAL -1)
    message(FATAL_ERROR "OpenVPN HTTP proxy patch anchor not found: ${anchor}")
  endif()
  string(REPLACE "${anchor}" "${replacement}" patched "${proxy_header_text}")
  set(proxy_header_text "${patched}" PARENT_SCOPE)
endfunction()
patch_proxy([=[                        else if (ntlm_phase_2_response_pending)
                            ntlm_auth_phase_2_pre();
]=] [=[                        else
                        {
                            proxy_eof_handler();
                            return;
                        }
]=])
patch_proxy([=[if (method == Any || method == Ntlm)]=] [=[if (method == Ntlm)]=])
patch_proxy([=[throw Exception("HTTP proxy authentication is disabled");]=]
  [=[{
                    proxy_error(Error::PROXY_NEED_CREDS, "HTTP proxy authentication is disabled");
                    return;
                }]=])
patch_proxy([=[throw Exception("HTTP proxy basic authentication not allowed by user preference");

                        basic_auth(*pa);]=]
  [=[{
                            proxy_error(Error::PROXY_NEED_CREDS, "HTTP proxy basic authentication not allowed");
                            return;
                        }

                        basic_auth(*pa);]=])
patch_proxy([=[throw Exception("HTTP proxy-authenticate method not allowed / supported");]=]
  [=[proxy_error(Error::PROXY_NEED_CREDS, "HTTP proxy authentication method not allowed");
                return;]=])
patch_proxy([=[                     || http_reply.status_code == HTTP::Status::ServiceUnavailable)]=]
  [=[                     || http_reply.status_code == HTTP::Status::ServiceUnavailable
                     || http_reply.status_code == 504)]=])
patch_proxy([=[proxy_error(Error::UNDEF, "HTTP proxy server could not connect to OpenVPN server");]=]
  [=[proxy_error(Error::PROXY_ERROR, "MasterVPN proxy could not reach the server");]=])
patch_proxy([=[        os << "on " << proxy_host << ':' << proxy_port << ": " << what;
]=] [=[        os << what;
]=])
patch_proxy([=[        os << "Transport error on '" << server_host]=]
  [=[        if (!proxy_established)
        {
            proxy_error(Error::PROXY_ERROR, "MasterVPN proxy unreachable");
            return;
        }
        os << "Transport error on '" << server_host]=])
patch_proxy([=[                stop();
                parent->transport_error(Error::UNDEF, os.str());
            }
        }
    }

    void http_proxy_send()]=] [=[                proxy_error(Error::PROXY_ERROR, "MasterVPN proxy unreachable");
            }
        }
    }

    void http_proxy_send()]=])
file(MAKE_DIRECTORY "${core_overlay}/openvpn/transport/client")
file(CONFIGURE OUTPUT "${core_overlay}/openvpn/transport/client/httpcli.hpp" CONTENT "${proxy_header_text}" @ONLY)

# push-peer-info: Core would send the hardware address of the network card on
# Windows and macOS. The server gets the TLS library's version only.
set(hwaddr_header "${OPENVPN3_SOURCE_DIR}/openvpn/netconf/hwaddr.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${hwaddr_header}")
file(SHA256 "${hwaddr_header}" hwaddr_header_hash)
if(NOT hwaddr_header_hash STREQUAL "f4510f546a9a6ccd445685c0eb37980f946328403d44bc2d9353793957cd2670")
  message(FATAL_ERROR "OpenVPN hardware address patch requires the verified 3.11.8 hwaddr.hpp")
endif()
file(MAKE_DIRECTORY "${core_overlay}/openvpn/netconf")
file(CONFIGURE OUTPUT "${core_overlay}/openvpn/netconf/hwaddr.hpp" CONTENT [=[
#pragma once
#include <string>
#include <openvpn/addr/ip.hpp>
#include <openvpn/addr/macaddr.hpp>
namespace openvpn {
inline std::string get_hwaddr(IP::Addr) { return {}; }
}
]=] @ONLY)

# Rekeying: Core keeps sending with the old key for hand-window (60 s) after a
# new one is ready, and a renewal the server starts meanwhile discards the new
# key. A server renewing more often than that has long dropped the old key, so
# nothing sent arrives while its pings keep the session alive. When the server
# asks for the next key, switch to the ready one first, as OpenVPN 2 does.
set(proto_header "${OPENVPN3_SOURCE_DIR}/openvpn/ssl/proto.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${proto_header}")
file(SHA256 "${proto_header}" proto_header_hash)
if(NOT proto_header_hash STREQUAL "f36354f3ff93b11b17217b906189a7f97f5ac5770c6fbae1dff903de66a38bdf")
  message(FATAL_ERROR "OpenVPN rekey patch requires the verified 3.11.8 proto.hpp")
endif()
file(READ "${proto_header}" proto_header_text)
set(rekey_anchor "        {\n            new_secondary_key(false);\n            return true;\n")
string(FIND "${proto_header_text}" "${rekey_anchor}" rekey_anchor_at)
if(rekey_anchor_at EQUAL -1)
  message(FATAL_ERROR "OpenVPN rekey patch anchor not found")
endif()
string(REPLACE "${rekey_anchor}" [=[
        {
            // MasterVPN: never discard an established key for one still in negotiation.
            if (secondary && secondary->data_channel_ready() && !secondary->invalidated())
                promote_secondary_to_primary();
            new_secondary_key(false);
            return true;
]=] proto_header_text "${proto_header_text}")
file(MAKE_DIRECTORY "${core_overlay}/openvpn/ssl")
file(CONFIGURE OUTPUT "${core_overlay}/openvpn/ssl/proto.hpp" CONTENT "${proto_header_text}" @ONLY)
