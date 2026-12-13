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
