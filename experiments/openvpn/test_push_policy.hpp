#pragma once
#ifndef MVP_OVPN_CONTROL_TEST
#error "Control injection is only for the native test executable."
#endif
#include <fstream>
#include <iterator>

namespace mastervpn {
// Friend access is generated only in the test executable. No exported ABI or
// production entry point can inject a decrypted server message.
struct ControlPolicyTest {
    static void deliver(openvpn::ClientProto::Session &session, const std::string &text) {
        openvpn::BufferPtr buffer = openvpn::BufferAllocatedRc::Create(text.size() + 1, 0);
        openvpn::ProtoContext::write_control_string(text, *buffer);
        session.control_recv(std::move(buffer));
    }
    static size_t accumulated(const openvpn::ClientProto::Session &session) {
        return session.received_options.size();
    }
    static void authenticate(openvpn::ClientProto::Session &session, openvpn::ClientCreds::Ptr creds) {
        session.creds = creds;
        openvpn::BufferAllocated buffer(4096, 0);
        session.client_auth(buffer);
        CHECK(buffer.size() > 0);
    }
    static openvpn::ClientCreds &credentials(openvpn::ClientProto::Session &session) {
        CHECK(session.creds);
        return *session.creds;
    }
    static openvpn::ClientProto::Session *of(openvpn::TransportClientParent *parent) {
        return static_cast<openvpn::ClientProto::Session *>(parent);
    }
    static void lose_connection(openvpn::ClientProto::Session &session) {
        session.transport_error(openvpn::Error::UNDEF, "synthetic");
    }
};
}

static void check_push_parser() {
    using Policy = mastervpn::PushPolicy;
    for (const char *options : {
        "topology subnet,ifconfig 10.8.0.2 255.255.255.0,route-gateway 10.8.0.1",
        "ifconfig-ipv6 fd00::2/64 fd00::1,route-ipv6 fd00:20::/64 vpn_gateway 5",
        "route 10.20.0.0 255.255.0.0 vpn_gateway 30,route 192.0.2.1,route-metric 20",
        "redirect-gateway def1 ipv6,block-outside-dns,tun-mtu 1400",
        "redirect-gateway ipv6 !ipv4",
        "dhcp-option DNS 10.8.0.1,dhcp-option DNS6 fd00::1",
        "dhcp-option DOMAIN corp.example,dhcp-option DOMAIN-SEARCH lab.example,dhcp-option DOMAIN corp",
        "dhcp-option DOMAIN a-b_c.0.example,dhcp-option DOMAIN CORP.Example",
        "dns server 0 address 10.8.0.1 fd00::1,dns server 127 address 10.8.0.2",
        "cipher AES-256-GCM,auth SHA256,key-derivation tls-ekm,peer-id 16777214",
        "protocol-flags cc-exit dyn-tls-crypt tls-ekm aead-epoch,ping 10,ping-restart 60",
        "auth-token synthetic-token,auth-token-user dXNlcg==",
        "comp-lzo no", "compress stub", "compress stub-v2",
        "\"topology\" \"subnet\",\"block-outside-dns\""
    }) {
        Policy policy;
        CHECK(policy.accept(std::string("PUSH_REPLY,") + options + ",push-continuation 2"));
    }
    for (const char *options : {
        "", "unknown value", "up /tmp/hook", "plugin /tmp/plugin", "config /tmp/nested",
        "compress", "compress lzo", "compress lz4", "compress lz4-v2", "compress migrate", "compress stub extra",
        "compress stub-v2 lzo", "comp-lzo", "comp-lzo yes", "comp-lzo adaptive", "comp-lzo no extra",
        "comp-lzo no,compress stub", "allow-compression no", "route-nopull", "pull-filter accept route",
        "block-outside-dns-evil", "block-outside-dns extra", "topology subnet extra", "topology p2p",
        "topology subnet,topology subnet", "?route 10.0.0.0", "-route 10.0.0.0", "--route 10.0.0.0",
        "route example.invalid", "route 10.1.2.3 255.255.0.0", "route 10.0.0.0 255.0.255.0",
        "route 10.0.0.0 255.0.0.0 net_gateway", "route 10.0.0.0 255.0.0.0 10.8.0.1",
        "route 10.0.0.0 255.0.0.0 vpn_gateway -1", "route 10.0.0.0 255.0.0.0 vpn_gateway 65536",
        "route-ipv6 fd00::1/64", "route-ipv6 10.0.0.0/8", "route-ipv6 fe80::%1/64",
        "route-ipv6 fd00::/64 net_gateway", "route-ipv6 fd00::/64 vpn_gateway 0 extra",
        "route-gateway dhcp", "route-gateway fd00::1", "ifconfig 10.8.0.2 10.8.0.5",
        "ifconfig 10.8.0.3 10.8.0.2", "ifconfig 10.8.0.0 10.8.0.1", "ifconfig 10.8.0.2 10.8.0.2",
        "topology net30,ifconfig 10.8.0.2 255.255.255.252", "topology subnet,ifconfig 10.8.0.2 10.8.0.1",
        "ifconfig fd00::2 fd00::1",
        "ifconfig-ipv6 fd00::2/129 fd00::1", "ifconfig-ipv6 fd00::2 fd00::1",
        "redirect-gateway bypass-dns", "redirect-gateway local", "redirect-gateway def1 def1",
        "redirect-private", "block-ipv4", "block-ipv6", "tun-mtu 575", "tun-mtu 9001", "tun-mtu +1400",
        "dhcp-option DOMAIN", "dhcp-option DOMAIN a.example b.example", "dhcp-option DOMAIN -a.example",
        "dhcp-option DOMAIN a-.example", "dhcp-option DOMAIN a..example", "dhcp-option DOMAIN .example",
        "dhcp-option DOMAIN a.example.", "dhcp-option DOMAIN a/b.example", "dhcp-option DOMAIN a\xc3\xa9.example",
        "dhcp-option DOMAIN-SEARCH a:b", "dhcp-option ADAPTER_DOMAIN_SUFFIX corp.example",
        "dhcp-option domain corp.example", "dhcp-option DNS 10.8.0.1 extra", "dhcp-option DNS fd00::1",
        "dhcp-option PROXY_HTTP proxy.invalid 8080", "dns search-domains private.invalid",
        "dns server -1 address 10.8.0.1", "dns server 128 address 10.8.0.1",
        "dns server 0 address 10.8.0.1:53", "dns server 0 address [fd00::1]:53",
        "dns server 0 transport DoT", "dns server 0 dnssec yes", "dns server 0 address resolver.invalid",
        "cipher none", "cipher AES-256-CBC", "auth none", "auth MD5", "key-derivation unknown",
        "protocol-flags unknown", "protocol-flags cc-exit cc-exit", "peer-id -1", "peer-id 16777215",
        "ping 0", "ping 3601", "ping-restart 1", "ping-restart 86401",
        "auth-token \"two words\"", "auth-token a extra", "auth-token-user invalid-base64",
        "auth-token a,auth-token-user AA==", "auth-token a,auth-token-user Cg==",
        "auth-token-user dXNlcg==", "echo secret", "setenv ignored value",
        "push-continuation 0", "push-continuation 1", "push-continuation 2,topology subnet",
        "push-continuation 2 extra", "push-continuation 2,push-continuation 2",
        "topology subnet\nup /tmp/hook", "topology\tsubnet", "route 10.0.0.1",
        "route-ipv6 fd00::/64", "redirect-gateway ipv6 !ipv4", "redirect-gateway",
        "ifconfig 10.8.0.2 255.255.255.0", "route-gateway 10.8.0.1",
        "dhcp-option DNS 10.8.0.1,dns server 0 address 10.8.0.2"
    }) {
        Policy policy;
        CHECK(!policy.accept(std::string("PUSH_REPLY,") + options));
        CHECK(!policy.accept("PUSH_REPLY,topology subnet")); // Rejection is sticky.
    }
    // Complete replies: Core defaults to net30, as many OpenVPN 2.x servers send.
    for (const char *options : {
        "ping 3,ping-restart 10,ifconfig 10.234.187.33 10.234.187.34,dhcp-option DNS 10.234.254.254,"
            "dhcp-option DNS 8.8.8.8,route-gateway 10.234.187.34,redirect-gateway def1",
        // A firewall's reply naming its domain alongside its resolver.
        "route 10.20.0.0 255.255.255.0,route 10.21.0.0 255.255.255.0,dhcp-option DNS 10.20.0.11,"
            "dhcp-option DOMAIN corp.example,route-gateway 10.8.0.1,topology subnet,ping 10,"
            "ping-restart 120,ifconfig 10.8.0.6 255.255.255.0,peer-id 1,cipher AES-256-GCM,"
            "protocol-flags cc-exit tls-ekm dyn-tls-crypt,tun-mtu 1500",
        "topology net30,ifconfig 10.8.0.6 10.8.0.5", "topology net30",
        "topology subnet,ifconfig 10.8.0.2 255.255.255.0"
    }) {
        Policy policy;
        CHECK(policy.accept(std::string("PUSH_REPLY,") + options));
    }
    Policy chunked;
    CHECK(chunked.accept("PUSH_REPLY,ifconfig 10.8.0.2 10.8.0.1,push-continuation 2"));
    CHECK(chunked.accept("PUSH_REPLY,topology net30,push-continuation 1"));
    Policy late_subnet;
    CHECK(late_subnet.accept("PUSH_REPLY,ifconfig 10.8.0.2 10.8.0.1,push-continuation 2"));
    CHECK(!late_subnet.accept("PUSH_REPLY,topology subnet,push-continuation 1"));
    for (const char *message : {"PUSH_REPLY", "PUSH_REPLYsuffix,topology subnet", "PUSH_UPDATE,?up /tmp/hook",
        "PUSH_UPDATE,-route 10.0.0.0", "PUSH_UPDATE,route 10.0.0.0", "PUSH_OTHER,ignored"}) {
        Policy policy;
        CHECK(!policy.accept(message));
    }
    Policy ordinary;
    CHECK(ordinary.accept("AUTH_FAILED,synthetic-reason"));
    CHECK(ordinary.accept("AUTH_PENDING,timeout 60"));
    CHECK(ordinary.accept("INFO,server message"));
    CHECK(ordinary.accept("HALT,server shutdown"));
    Policy nul;
    std::string embedded = "PUSH_REPLY,topology subnet";
    embedded.push_back('\0');
    CHECK(!nul.accept(embedded + ",up /tmp/hook"));
    Policy unicode;
    CHECK(!unicode.accept("PUSH_REPLY,topology subn\xc3\xa9t"));
    Policy too_long;
    CHECK(!too_long.accept("PUSH_REPLY,auth-token " + std::string(4097, 'x')));
    Policy token_limit;
    CHECK(token_limit.accept("PUSH_REPLY,auth-token " + std::string(256, 'x')));
    Policy token_overflow;
    CHECK(!token_overflow.accept("PUSH_REPLY,auth-token " + std::string(257, 'x')));
    Policy user_limit;
    const openvpn::Base64 codec;
    CHECK(user_limit.accept("PUSH_REPLY,auth-token a,auth-token-user " + codec.encode(std::string(255, 'u'))));
    Policy user_overflow;
    CHECK(!user_overflow.accept("PUSH_REPLY,auth-token a,auth-token-user " + codec.encode(std::string(256, 'u'))));
    // A label holds 63 bytes and a name 253.
    const std::string label(63, 'a');
    Policy label_limit;
    CHECK(label_limit.accept("PUSH_REPLY,dhcp-option DOMAIN " + label + ".example"));
    Policy label_overflow;
    CHECK(!label_overflow.accept("PUSH_REPLY,dhcp-option DOMAIN a" + label + ".example"));
    const std::string longest = label + "." + label + "." + label + "." + std::string(61, 'a');
    Policy name_limit;
    CHECK(longest.size() == 253 && name_limit.accept("PUSH_REPLY,dhcp-option DOMAIN " + longest));
    Policy name_overflow;
    CHECK(!name_overflow.accept("PUSH_REPLY,dhcp-option DOMAIN " + longest + "a"));
    // refused() names the option (and its keyword), never its values.
    for (const auto &[options, reason] : std::vector<std::pair<std::string, std::string>>{
        {"dhcp-option PROXY_HTTP proxy.invalid 8080", "dhcp-option PROXY_HTTP"},
        {"dhcp-option DOMAIN a..example", "dhcp-option DOMAIN"},
        {"route 10.1.2.3 255.255.0.0", "route"},
        {"cipher AES-256-CBC", "cipher AES-256-CBC"},
        {"dns server 0 transport DoT", "dns server"},
        {"compress", "compress"},
        {"?route 10.0.0.0", "unrecognized option"},
        {"route-gateway 10.8.0.1", "IPv4 routes without ifconfig"},
        {"route-ipv6 fd00::/64", "IPv6 routes without ifconfig-ipv6"},
        {"dhcp-option DNS 10.8.0.1,dns server 0 address 10.8.0.2", "dns with dhcp-option"},
        {"topology net30,ifconfig 10.8.0.2 10.8.0.9", "ifconfig for topology net30"},
        {"auth-token-user dXNlcg==", "auth-token-user without auth-token"}}) {
        Policy policy;
        CHECK(policy.refused().empty() && !policy.accept("PUSH_REPLY," + options));
        CHECK(policy.refused() == reason);
        CHECK(!policy.accept("PUSH_REPLY,topology subnet") && policy.refused() == reason);
    }
    Policy accepted;
    CHECK(accepted.accept("PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0") && accepted.refused().empty());
    Policy other;
    CHECK(!other.accept("PUSH_OTHER,ignored") && other.refused() == "unsupported PUSH_OTHER");
    Policy bare;
    CHECK(!bare.accept("PUSH_REPLY") && bare.refused() == "unsupported PUSH_REPLY");
    Policy huge;
    CHECK(!huge.accept("PUSH_REPLY," + std::string(Policy::message_limit, ' ')));
    Policy multi;
    CHECK(multi.accept("PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,push-continuation 2"));
    CHECK(multi.accept("PUSH_REPLY,route 10.0.0.0 255.0.0.0,push-continuation 2"));
    CHECK(multi.accept("PUSH_REPLY,block-outside-dns,push-continuation 1"));
    CHECK(multi.accept("PUSH_REPLY,auth-token first"));
    CHECK(multi.accept("PUSH_REPLY,auth-token second,auth-token-user dXNlcg=="));
    CHECK(!multi.accept("PUSH_REPLY,auth-token third,route 10.0.0.1"));
    Policy duplicate;
    CHECK(duplicate.accept("PUSH_REPLY,topology subnet,push-continuation 2"));
    CHECK(!duplicate.accept("PUSH_REPLY,topology subnet,push-continuation 1"));
    Policy refreshed_user;
    CHECK(refreshed_user.accept("PUSH_REPLY,topology subnet"));
    CHECK(!refreshed_user.accept("PUSH_REPLY,auth-token-user dXNlcg=="));
    Policy refreshed_duplicate;
    CHECK(refreshed_duplicate.accept("PUSH_REPLY,topology subnet"));
    CHECK(!refreshed_duplicate.accept("PUSH_REPLY,auth-token a,auth-token b"));
    Policy full;
    CHECK(full.accept("PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,ifconfig-ipv6 fd00::2/64 fd00::1,"
        "redirect-gateway def1 ipv6,route 10.0.0.0 255.0.0.0,route-ipv6 fd00:20::/64,"
        "block-outside-dns,dhcp-option DNS 10.8.0.1,tun-mtu 1400,cipher AES-256-GCM"));
    Policy mixed_dns;
    CHECK(mixed_dns.accept("PUSH_REPLY,dhcp-option DNS 10.8.0.1,push-continuation 2"));
    CHECK(!mixed_dns.accept("PUSH_REPLY,dns server 0 address 10.8.0.2,push-continuation 2"));
    Policy dns_limit;
    std::string dns = "PUSH_REPLY,dns server 0 address";
    for (int i = 0; i < 8; ++i) dns += " 10.8.0.1";
    CHECK(dns_limit.accept(dns));
    Policy too_many_dns;
    CHECK(!too_many_dns.accept(dns + " 10.8.0.1"));
    Policy chunks;
    for (size_t i = 0; i < Policy::chunk_limit; ++i) CHECK(chunks.accept("PUSH_REPLY,route 10.0.0.1,push-continuation 2"));
    CHECK(!chunks.accept("PUSH_REPLY,route 10.0.0.2,push-continuation 1"));
    Policy count;
    std::string many = "PUSH_REPLY,";
    for (size_t i = 0; i < Policy::option_limit; ++i) many += "route 10.0.0.1,";
    CHECK(!count.accept(many + "push-continuation 2"));
    // Small independent chunks must still obey the aggregate input budget.
    Policy total;
    const std::string padded = "PUSH_REPLY,route 10.0.0.1," + std::string(30000, ' ') + "push-continuation 2";
    for (int i = 0; i < 4; ++i) CHECK(total.accept(padded));
    CHECK(!total.accept(padded));
}

struct CompressErrors : openvpn::SessionStats {
    unsigned seen = 0;
    void error(const size_t type, const std::string * = nullptr) override { seen += type == openvpn::Error::COMPRESS_ERROR; }
};
// Only the accepted framings, as Core builds them from the profile. A frame
// that claims a compressor is emptied and counted, never decompressed.
static void check_stub_framing() {
    using Context = openvpn::CompressContext;
    const auto frame = openvpn::frame_init(false, 1500, 1500, true);
    for (const auto &[type, op_first] : {std::pair{Context::LZO_STUB, true}, std::pair{Context::COMP_STUB, true},
            std::pair{Context::COMP_STUBv2, false}}) {
        for (const unsigned op : {0x66u, 0x67u, 0x68u, 0x69u, 0x01u, 0x02u, 0x0bu}) { // LZO, LZ4, snappy, and v2's own numbers.
            openvpn::RCPtr<CompressErrors> stats(new CompressErrors());
            auto stub = Context(type, false).new_compressor(frame, stats);
            CHECK(stub);
            openvpn::BufferAllocated buffer(2048, 0);
            frame->prepare(openvpn::Frame::DECRYPT_WORK, buffer);
            if (!op_first) buffer.push_back(0x50);
            buffer.push_back(static_cast<unsigned char>(op));
            for (int i = 0; i < 64; ++i) buffer.push_back(static_cast<unsigned char>(i));
            stub->decompress(buffer);
            CHECK(buffer.empty() && stats->seen == 1);
        }
        openvpn::RCPtr<CompressErrors> stats(new CompressErrors());
        auto stub = Context(type, false).new_compressor(frame, stats);
        openvpn::BufferAllocated buffer(2048, 0);
        frame->prepare(openvpn::Frame::DECRYPT_WORK, buffer);
        const std::string packet = "Pplain packet"; // v2 escapes this first byte.
        for (const char ch : packet) buffer.push_back(static_cast<unsigned char>(ch));
        stub->compress(buffer, false);
        stub->decompress(buffer);
        CHECK(std::string(reinterpret_cast<const char *>(buffer.c_data()), buffer.size()) == packet);
        CHECK(!stats->seen);
    }
}

struct PushTestNotify : openvpn::ClientProto::NotifyCallback {
    unsigned terminated = 0;
    void client_proto_terminate() override { ++terminated; }
};
struct PushTestEvents : openvpn::ClientEvent::Queue {
    void add_event(openvpn::ClientEvent::Base::Ptr) override {}
};

static void check_control_policy(const char *fixture) {
    check_push_parser();
    check_stub_framing();
    std::ifstream file(fixture);
    CHECK(file.good());
    const std::string source{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    openvpn::OptionList options;
    const auto parsed = openvpn::ParseClientConfig::parse(source, nullptr, options);
    CHECK(!parsed.error());
    mvp_ovpn builder;
    openvpn::ClientOptions::Config config;
    config.builder = &builder;
    config.extern_transport_factory = &builder;
    config.clientconf.disableClientCert = true;
    config.proto_context_options.reset(new openvpn::ProtoContextCompressionOptions());
    config.cli_stats = new openvpn::SessionStats();
    config.cli_events = new PushTestEvents();
    openvpn::ClientOptions client_options(options, config);
    const auto session_config = client_options.client_config(false);
    // Exercise the actual Core serialization hook across fresh protocol sessions,
    // including an internal reconnect that reuses the same credential object.
    for (int challenge : {0, 1, 2}) {
        openvpn::ClientCreds::Ptr creds = new openvpn::ClientCreds();
        creds->set_username("test"); creds->set_password("synthetic");
        if (challenge != 2) creds->set_response("123456");
        if (challenge) creds->set_dynamic_challenge_cookie(challenge == 2 ? "CRV1::state:dGVzdA==:Approve" : "CRV1:R:state:dGVzdA==:Code", "test");
        for (int attempt = 0; attempt < 2; ++attempt) {
            openvpn_io::io_context auth_context;
            PushTestNotify auth_notify;
            openvpn::ClientProto::Session::Ptr auth_session = new openvpn::ClientProto::Session(auth_context, *session_config, &auth_notify);
            bool refused = false;
            try { mastervpn::ControlPolicyTest::authenticate(*auth_session, creds); }
            catch (const openvpn::ErrorCode &error) { refused = error.code() == openvpn::Error::NEED_CREDS; }
            CHECK(refused == (attempt != 0));
        }
    }
    std::string embedded = "PUSH_REPLY,block-outside-dns";
    embedded.push_back('\0');
    embedded += ",up /tmp/synthetic-secret";
    // The reason names what was refused and never repeats a value.
    for (const auto &[message, reason] : std::vector<std::pair<std::string, std::string>>{
        {"PUSH_REPLY,up /tmp/synthetic-secret", "up"},
        {"PUSH_REPLY,block-outside-dns-evil", "block-outside-dns-evil"},
        {"PUSH_UPDATE,?up /tmp/synthetic-secret", "unsupported PUSH_UPDATE"},
        {"PUSH_UPDATE,-route 10.0.0.0", "unsupported PUSH_UPDATE"},
        {"PUSH_REPLY,topology subnet\nup /tmp/synthetic-secret", "reply not printable ASCII"},
        {"PUSH_REPLY,topology subnet", "repeated topology subnet"},
        {embedded, "reply not printable ASCII"}}) {
        openvpn_io::io_context context;
        PushTestNotify notify;
        openvpn::ClientProto::Session::Ptr session = new openvpn::ClientProto::Session(context, *session_config, &notify);
        const auto before = mastervpn::ControlPolicyTest::accumulated(*session);
        // Valid partial data reaches real Core; the second message must be rejected
        // before Core merges it, strips update prefixes, or ignores bad UTF-8/control bytes.
        mastervpn::ControlPolicyTest::deliver(*session, "PUSH_REPLY,topology subnet,push-continuation 2");
        CHECK(session->fatal() == openvpn::Error::UNDEF && notify.terminated == 0);
        const auto partial = mastervpn::ControlPolicyTest::accumulated(*session);
        CHECK(partial == before + 2);
        mastervpn::ControlPolicyTest::deliver(*session, message);
        CHECK(session->fatal() == openvpn::Error::CLIENT_HALT && notify.terminated == 1);
        CHECK(std::exchange(mastervpn::refused_push, {}) == reason);
        CHECK(mastervpn::ControlPolicyTest::accumulated(*session) == partial);
        CHECK(builder.read_offer().state == MVP_TUN_EMPTY);
    }
    // A server's own halt is never taken for a refusal of this host's.
    {
        openvpn_io::io_context halt_context;
        PushTestNotify halt_notify;
        openvpn::ClientProto::Session::Ptr halted = new openvpn::ClientProto::Session(halt_context, *session_config, &halt_notify);
        mastervpn::ControlPolicyTest::deliver(*halted, "HALT,MasterVPN rejected server push: unsupported PUSH_UPDATE");
        CHECK(halted->fatal() == openvpn::Error::CLIENT_HALT && halt_notify.terminated == 1);
        CHECK(mastervpn::refused_push.empty());
    }
    // As the adapter writes it for a profile with its own silence limit: the
    // server's is dropped and the profile's stands.
    {
        openvpn::OptionList own;
        CHECK(!openvpn::ParseClientConfig::parse("pull-filter ignore ping-restart\nping-restart \"60\"\n" + source, nullptr, own).error());
        openvpn::ClientOptions own_options(own, config);
        const auto own_config = own_options.client_config(false);
        CHECK(own_config->proto_context_config->keepalive_timeout == openvpn::Time::Duration::seconds(60));
        openvpn_io::io_context own_context;
        PushTestNotify own_notify;
        openvpn::ClientProto::Session::Ptr own_session = new openvpn::ClientProto::Session(own_context, *own_config, &own_notify);
        const auto before = mastervpn::ControlPolicyTest::accumulated(*own_session);
        mastervpn::ControlPolicyTest::deliver(*own_session, "PUSH_REPLY,ping 10,ping-restart 3600,push-continuation 2");
        CHECK(own_session->fatal() == openvpn::Error::UNDEF);
        CHECK(mastervpn::ControlPolicyTest::accumulated(*own_session) == before + 2);
    }
    // Unrelated authentication controls still use Core's own handling.
    // One the server calls temporary is final too: without a fatal error Core
    // would connect again and send the password again.
    for (const char *refusal : {
        "AUTH_FAILED", "AUTH_FAILED,synthetic", "AUTH_FAILED,TEMP", "AUTH_FAILED,TEMP:synthetic",
        "AUTH_FAILED,TEMP[backoff 1,advance no]:synthetic", "AUTH_FAILED,TEMP[backoff 0,advance remote]"}) {
        openvpn_io::io_context context;
        PushTestNotify notify;
        openvpn::ClientProto::Session::Ptr session = new openvpn::ClientProto::Session(context, *session_config, &notify);
        mastervpn::ControlPolicyTest::deliver(*session, refusal);
        CHECK(session->fatal() == openvpn::Error::AUTH_FAILED && notify.terminated == 1);
    }
    std::puts("OpenVPN raw push policy: exact directives, limits, continuations, token refresh, and Core fatal rejection passed.");
}
