# Preserve the verified checkout. Compile reviewed, hash-checked header overlays.
# Included, this file makes the patched copies build outputs; the build then runs
# it as a script to write them. Each copy defines MASTERVPN_OVERLAY_<NAME> as this
# file's own hash, and core_overlays.hpp stops the compiler when a target gets
# another copy or upstream's header.
set(overlay_headers client/cliproto client/clicreds common/unicode transport/client/httpcli http/reply
  netconf/hwaddr ssl/proto)
file(SHA256 "${CMAKE_CURRENT_LIST_FILE}" overlay_recipe)
string(SUBSTRING "${overlay_recipe}" 0 8 overlay_recipe)
if(NOT CMAKE_SCRIPT_MODE_FILE)
  file(READ "${CMAKE_CURRENT_LIST_DIR}/core_overlays.hpp" overlay_checks)
  foreach(name IN LISTS overlay_headers)
    string(FIND "${overlay_checks}" "header: ${name}.hpp\"" overlay_check_at)
    if(overlay_check_at EQUAL -1)
      message(FATAL_ERROR "core_overlays.hpp does not check the OpenVPN overlay ${name}")
    endif()
  endforeach()
  # A directory per recipe: a reused build tree writes new copies whatever the
  # files' times say.
  set(core_overlay "${CMAKE_CURRENT_BINARY_DIR}/core-overlay/${overlay_recipe}")
  list(TRANSFORM overlay_headers APPEND ".hpp")
  list(TRANSFORM overlay_headers PREPEND "${core_overlay}/openvpn/" OUTPUT_VARIABLE overlay_copies)
  list(TRANSFORM overlay_headers PREPEND "${OPENVPN3_SOURCE_DIR}/openvpn/" OUTPUT_VARIABLE overlay_sources)
  add_custom_command(OUTPUT ${overlay_copies}
    COMMAND "${CMAKE_COMMAND}" "-DOPENVPN3_SOURCE_DIR=${OPENVPN3_SOURCE_DIR}" "-Dcore_overlay=${core_overlay}"
      -P "${CMAKE_CURRENT_LIST_FILE}"
    DEPENDS "${CMAKE_CURRENT_LIST_FILE}" ${overlay_sources}
    COMMENT "Patching OpenVPN Core headers"
    VERBATIM)
  # Runs in every build: a recipe newer than the configuration stops it, also
  # one whose file time is older.
  add_custom_target(core_overlay_headers
    COMMAND "${CMAKE_COMMAND}" "-Dconfigured_recipe=${overlay_recipe}" -P "${CMAKE_CURRENT_LIST_FILE}"
    DEPENDS ${overlay_copies}
    VERBATIM)
  function(use_core_overlay target)
    add_dependencies(${target} core_overlay_headers)
    target_include_directories(${target} BEFORE PRIVATE "${core_overlay}")
    # A changed recipe changes every compile command, so nothing stale is kept.
    target_compile_definitions(${target} PRIVATE "MASTERVPN_OVERLAYS=0x${overlay_recipe}")
  endfunction()
  return()
endif()
cmake_minimum_required(VERSION 3.24)
if(DEFINED configured_recipe)
  if(NOT configured_recipe STREQUAL overlay_recipe)
    message(FATAL_ERROR "The OpenVPN overlays changed since this build was configured; run cmake again")
  endif()
  return()
endif()

# Every patch goes through this: a text that a new Core has no longer, or more
# than once, must stop the build, not leave the header as it was.
function(patch_header variable anchor replacement)
  string(FIND "${${variable}}" "${anchor}" anchor_at)
  if(anchor_at EQUAL -1)
    message(FATAL_ERROR "OpenVPN patch anchor not found for ${variable}: ${anchor}")
  endif()
  string(FIND "${${variable}}" "${anchor}" last_anchor_at REVERSE)
  if(NOT last_anchor_at EQUAL anchor_at)
    message(FATAL_ERROR "OpenVPN patch anchor found more than once for ${variable}: ${anchor}")
  endif()
  string(REPLACE "${anchor}" "${replacement}" patched "${${variable}}")
  set(${variable} "${patched}" PARENT_SCOPE)
endfunction()

# The marker goes inside the include guard: it is defined only when this copy's
# own text is compiled.
function(write_overlay name guard text)
  if(NOT name IN_LIST overlay_headers)
    message(FATAL_ERROR "OpenVPN overlay ${name} is not in overlay_headers")
  endif()
  get_filename_component(marker "${name}" NAME)
  string(TOUPPER "${marker}" marker)
  set(guard "#define ${guard}\n")
  patch_header(text "${guard}" "${guard}#define MASTERVPN_OVERLAY_${marker} 0x${overlay_recipe}\n")
  file(WRITE "${core_overlay}/openvpn/${name}.hpp" "${text}")
endfunction()

set(core_header "${OPENVPN3_SOURCE_DIR}/openvpn/client/cliproto.hpp")
file(SHA256 "${core_header}" core_header_hash)
if(NOT core_header_hash STREQUAL "9d271b7243f021799087d5924189ae73043ddd324ed342b5822450ba496663d2")
  message(FATAL_ERROR "OpenVPN control policy patch requires the verified 3.11.9 cliproto.hpp")
endif()
file(READ "${core_header}" core_header_text)
patch_header(core_header_text "namespace openvpn::ClientProto {"
  "#include \"push_policy.hpp\"\n\nnamespace openvpn::ClientProto {")
set(control_anchor "    void control_recv(BufferPtr &&app_bp) override\n    {\n        const std::string msg = ProtoContext::read_control_string<std::string>(*app_bp);")
set(control_hook [=[
        // MasterVPN: inspect push text before Core ignores or transforms options.
        if (!mastervpn_push_policy.accept(msg))
        {
            ::mastervpn::refused_push = mastervpn_push_policy.refused();
            transport_error(Error::CLIENT_HALT, "MasterVPN rejected server push");
            return;
        }
]=])
patch_header(core_header_text "${control_anchor}" "${control_anchor}\n${control_hook}")
set(member_anchor "    OptionListContinuation received_options;")
set(policy_member [=[
    ::mastervpn::PushPolicy mastervpn_push_policy;
#ifdef MVP_OVPN_CONTROL_TEST
    friend struct ::mastervpn::ControlPolicyTest;
#endif
]=])
patch_header(core_header_text "${member_anchor}" "${member_anchor}\n${policy_member}")
patch_header(core_header_text "creds->get_password(), buf" "creds->take_auth_password(), buf")
# AUTH_FAILED,TEMP: Core would sign in again by itself, with the password, as
# often as the server asks. A refused sign-in ends the attempt, whatever the
# server calls it.
set(temporary_anchor "            log_reason = \"AUTH_FAILED_TEMP:\" + parse_auth_failed_temp(std::string(reason, 4));")
patch_header(core_header_text "${temporary_anchor}" "${temporary_anchor}
            // MasterVPN: a temporary refusal is final like any other.
            fatal_ = Error::AUTH_FAILED;
            fatal_reason_ = reason;")
write_overlay(client/cliproto OPENVPN_CLIENT_CLIPROTO_H "${core_header_text}")

set(creds_header "${OPENVPN3_SOURCE_DIR}/openvpn/client/clicreds.hpp")
file(SHA256 "${creds_header}" creds_header_hash)
if(NOT creds_header_hash STREQUAL "74c69dd455d24977f7bae9715ef0bc835cd7eaa4e49d5e19dd263fc4673297c4")
  message(FATAL_ERROR "OpenVPN authentication patch requires the verified 3.11.9 clicreds.hpp")
endif()
file(READ "${creds_header}" creds_header_text)
patch_header(creds_header_text "#include <string>" "#include <string>\n#include <openvpn/error/excode.hpp>")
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
        if (!session_id_defined() && !result.empty())
            mastervpn_password_unanswered = true;
        return result;
    }

    // MasterVPN: a password went to the server, which has not let the client in since.
    bool password_unanswered() const
    {
        return mastervpn_password_unanswered;
    }

    void password_accepted()
    {
        mastervpn_password_unanswered = false;
    }

]=])
patch_header(creds_header_text "    std::string get_password() const" "${auth_hook}    std::string get_password() const")
patch_header(creds_header_text "    bool need_user_interaction_ = false;" "    bool need_user_interaction_ = false;\n    bool mastervpn_response_used = false;\n    bool mastervpn_password_unanswered = false;")
write_overlay(client/clicreds OPENVPN_CLIENT_CLICREDS_H "${creds_header_text}")

# Upstream utf8_length() clamps a sequence to the whole string, not the bytes left,
# so a multibyte lead near the end of an option reads past the buffer (found by
# openvpn_profile_fuzz). Treat a truncated final sequence as one illegal byte.
set(unicode_header "${OPENVPN3_SOURCE_DIR}/openvpn/common/unicode.hpp")
file(SHA256 "${unicode_header}" unicode_header_hash)
if(NOT unicode_header_hash STREQUAL "4e9f4dfceca1e6de1989e847ac27443744ad90d326b4ea6f8d3bb398ed9dded2")
  message(FATAL_ERROR "OpenVPN UTF-8 bounds patch requires the verified 3.11.9 unicode.hpp")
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
patch_header(unicode_header_text "${unicode_anchor}" "${unicode_fix}")
write_overlay(common/unicode OPENVPN_COMMON_UNICODE_H "${unicode_header_text}")

# HTTP proxy: a reply other than 200 is acted on once its header is complete
# instead of when the proxy closes; NTLM (MD4, DES) is never offered; every
# failure carries a fixed text or Core's own code, never the proxy's words.
set(proxy_header "${OPENVPN3_SOURCE_DIR}/openvpn/transport/client/httpcli.hpp")
file(SHA256 "${proxy_header}" proxy_header_hash)
if(NOT proxy_header_hash STREQUAL "b02456586a844e3a7ed34eea76551cc79539874a1db8224675c6c5ccf81f4ac2")
  message(FATAL_ERROR "OpenVPN HTTP proxy patch requires the verified 3.11.9 httpcli.hpp")
endif()
file(READ "${proxy_header}" proxy_header_text)
patch_header(proxy_header_text [=[                        else if (ntlm_phase_2_response_pending)
                            ntlm_auth_phase_2_pre();
]=] [=[                        else
                        {
                            proxy_eof_handler();
                            return;
                        }
]=])
patch_header(proxy_header_text [=[if (method == Any || method == Ntlm)]=] [=[if (method == Ntlm)]=])
patch_header(proxy_header_text [=[throw Exception("HTTP proxy authentication is disabled");]=]
  [=[{
                    proxy_error(Error::PROXY_NEED_CREDS, "HTTP proxy authentication is disabled");
                    return;
                }]=])
patch_header(proxy_header_text [=[throw Exception("HTTP proxy basic authentication not allowed by user preference");

                        basic_auth(*pa);]=]
  [=[{
                            proxy_error(Error::PROXY_NEED_CREDS, "HTTP proxy basic authentication not allowed");
                            return;
                        }

                        basic_auth(*pa);]=])
patch_header(proxy_header_text [=[throw Exception("HTTP proxy-authenticate method not allowed / supported");]=]
  [=[proxy_error(Error::PROXY_NEED_CREDS, "HTTP proxy authentication method not allowed");
                return;]=])
patch_header(proxy_header_text [=[                     || http_reply.status_code == HTTP::Status::ServiceUnavailable)]=]
  [=[                     || http_reply.status_code == HTTP::Status::ServiceUnavailable
                     || http_reply.status_code == 504)]=])
patch_header(proxy_header_text [=[proxy_error(Error::UNDEF, "HTTP proxy server could not connect to OpenVPN server");]=]
  [=[proxy_error(Error::PROXY_ERROR, "MasterVPN proxy could not reach the server");]=])
patch_header(proxy_header_text [=[        os << "on " << proxy_host << ':' << proxy_port << ": " << what;
]=] [=[        os << what;
]=])
patch_header(proxy_header_text [=[        os << "Transport error on '" << server_host]=]
  [=[        if (!proxy_established)
        {
            proxy_error(Error::PROXY_ERROR, "MasterVPN proxy unreachable");
            return;
        }
        os << "Transport error on '" << server_host]=])
patch_header(proxy_header_text [=[                stop();
                parent->transport_error(Error::UNDEF, os.str());
            }
        }
    }

    void http_proxy_send()]=] [=[                proxy_error(Error::PROXY_ERROR, "MasterVPN proxy unreachable");
            }
        }
    }

    void http_proxy_send()]=])
write_overlay(transport/client/httpcli OPENVPN_TRANSPORT_CLIENT_HTTPCLI_H "${proxy_header_text}")

# Upstream sums the digits of a reply's version and status code without a limit,
# which overflows an int (found by openvpn_proxy_fuzz): 4294967496 read as 200.
# Refuse a number above 999.
set(reply_header "${OPENVPN3_SOURCE_DIR}/openvpn/http/reply.hpp")
file(SHA256 "${reply_header}" reply_header_hash)
if(NOT reply_header_hash STREQUAL "6bd4363cc33f0ad61d316df5b94edfc5ee837cfa983d1909c34c4c0acc9101a0")
  message(FATAL_ERROR "OpenVPN HTTP reply patch requires the verified 3.11.9 reply.hpp")
endif()
file(READ "${reply_header}" reply_header_text)
foreach(field http_version_major http_version_minor status_code)
  set(reply_anchor "            else if (Util::is_digit(input))\n            {\n                req.${field} =")
  patch_header(reply_header_text "${reply_anchor}"
    "            else if (Util::is_digit(input) && req.${field} < 100) // MasterVPN: at most 999.\n            {\n                req.${field} =")
endforeach()
write_overlay(http/reply OPENVPN_HTTP_REPLY_H "${reply_header_text}")

# push-peer-info: Core would send the hardware address of the network card on
# Windows and macOS. The server gets the TLS library's version only.
set(hwaddr_header "${OPENVPN3_SOURCE_DIR}/openvpn/netconf/hwaddr.hpp")
file(SHA256 "${hwaddr_header}" hwaddr_header_hash)
if(NOT hwaddr_header_hash STREQUAL "f4510f546a9a6ccd445685c0eb37980f946328403d44bc2d9353793957cd2670")
  message(FATAL_ERROR "OpenVPN hardware address patch requires the verified 3.11.9 hwaddr.hpp")
endif()
write_overlay(netconf/hwaddr OPENVPN_NETCONF_HWADDR_H [=[
#ifndef OPENVPN_NETCONF_HWADDR_H
#define OPENVPN_NETCONF_HWADDR_H
#include <string>
#include <openvpn/addr/ip.hpp>
#include <openvpn/addr/macaddr.hpp>
namespace openvpn {
inline std::string get_hwaddr(IP::Addr) { return {}; }
}
#endif
]=])

# Rekeying: Core keeps sending with the old key for hand-window (60 s) after a
# new one is ready, and a renewal the server starts meanwhile discards the new
# key. A server renewing more often than that has long dropped the old key, so
# nothing sent arrives while its pings keep the session alive. When the server
# asks for the next key, make the switch that is still due first. Only a key
# that is negotiated and was never in use has one due: after a switch the
# retired key, also ready, takes its place as `secondary` and must not return.
set(proto_header "${OPENVPN3_SOURCE_DIR}/openvpn/ssl/proto.hpp")
file(SHA256 "${proto_header}" proto_header_hash)
if(NOT proto_header_hash STREQUAL "a46d8257906a04fe1134672b8da3d2826c58d2f35e1166193ffb2977d3ba0880")
  message(FATAL_ERROR "OpenVPN rekey patch requires the verified 3.11.9 proto.hpp")
endif()
file(READ "${proto_header}" proto_header_text)
# Each renewal the server asks for costs a TLS handshake and has no limit in
# Core. A request that is dropped here is one the server repeats. Only a request
# that Core accepted counts, or forged ones would keep the server's out.
set(rekey_anchor "        {\n            new_secondary_key(false);\n            return true;\n")
patch_header(proto_header_text "${rekey_anchor}" [=[
        {
            next_requested_renewal_ = *now_ + Time::Duration::seconds(2);
            // MasterVPN: never discard a new established key for one still in negotiation.
            if (secondary && secondary->become_primary_time().defined() && !secondary->invalidated())
                promote_secondary_to_primary();
            new_secondary_key(false);
            return true;
]=])
patch_header(proto_header_text "    bool renegotiate_request(Packet &pkt)\n    {\n" [=[
    bool renegotiate_request(Packet &pkt)
    {
        // MasterVPN: at most one renewal every two seconds at the server's request.
        if (*now_ < next_requested_renewal_)
            return false;

]=])
patch_header(proto_header_text "    Time keepalive_expire; // time in future" [=[
    Time next_requested_renewal_; // MasterVPN: see renegotiate_request().
    Time keepalive_expire; // time in future]=])
write_overlay(ssl/proto OPENVPN_SSL_PROTO_H "${proto_header_text}")
