#define _POSIX_C_SOURCE 200809L
#include "adapter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "Check failed at line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)
_Static_assert(sizeof(mvp_snapshot) == 72, "snapshot layout");
_Static_assert(offsetof(mvp_snapshot, connected) == 52, "connected offset");
_Static_assert(offsetof(mvp_snapshot, connection_generation) == 56, "generation offset");
_Static_assert(offsetof(mvp_snapshot, failure) == 64, "failure offset");
_Static_assert(offsetof(mvp_snapshot, reserved) == 68, "reserved offset");
#if defined(_WIN32)
static void delay(void) { Sleep(10); }
#else
static void delay(void) { const struct timespec time = {0, 10000000}; nanosleep(&time, NULL); }
#endif
static const uint8_t user[] = "synthetic-user";
static const uint8_t pass[] = "synthetic-password-not-a-secret";
#ifdef MVP_OVPN_TEST_TRANSPORT
extern int mvp_ovpn_test_prepare_tun(mvp_ovpn *, uint32_t);
extern int mvp_ovpn_test_prepare_auth(mvp_ovpn *, uint32_t);
extern int mvp_ovpn_test_auth_credentials(mvp_ovpn *, uint32_t);
#endif
static void credentials(mvp_ovpn *client) {
    uint8_t *borrowed_user = malloc(sizeof(user)), *borrowed_pass = malloc(sizeof(pass));
    CHECK(borrowed_user && borrowed_pass);
    memcpy(borrowed_user, user, sizeof(user)); memcpy(borrowed_pass, pass, sizeof(pass));
    CHECK(mvp_ovpn_credentials(client, borrowed_user, sizeof(user)-1, borrowed_pass, sizeof(pass)-1, NULL, 0) == MVP_OK);
    memset(borrowed_user, 0, sizeof(user)); memset(borrowed_pass, 0, sizeof(pass));
    free(borrowed_user); free(borrowed_pass);
}
static mvp_ovpn *create(const uint8_t *profile, size_t length) {
    mvp_ovpn *client = NULL;
    mvp_profile_info info;
    uint8_t *borrowed_profile = malloc(length); CHECK(borrowed_profile);
    memcpy(borrowed_profile, profile, length);
    CHECK(mvp_ovpn_create(borrowed_profile, length, 0, &info, &client) == MVP_OK);
    memset(borrowed_profile, 0, length); free(borrowed_profile);
    CHECK(client && info.requires_password && !info.static_challenge);
    return client;
}
int main(int argc, char **argv) {
    CHECK(argc == 2 && mvp_ovpn_abi_version() == 17);
    uint8_t profile[262145];
    FILE *file = fopen(argv[1], "rb"); CHECK(file);
    size_t length = fread(profile, 1, sizeof(profile)-1, file);
    CHECK(!ferror(file) && feof(file) && length); CHECK(fclose(file) == 0);
    profile[length] = 0;
    mvp_profile_info info;
    mvp_ovpn *client = (mvp_ovpn *)(uintptr_t)1;
    CHECK(mvp_ovpn_create(NULL, 1, 0, &info, &client) == MVP_INVALID_ARGUMENT && !client);
    CHECK(mvp_ovpn_create(profile, length, 2, &info, &client) == MVP_INVALID_ARGUMENT && !client);
    CHECK(mvp_ovpn_create(profile, 262145, 0, &info, &client) == MVP_INVALID_ARGUMENT && !client);
    CHECK(mvp_ovpn_create(profile, length+1, 0, &info, &client) == MVP_INVALID_ARGUMENT && !client);
    CHECK(mvp_ovpn_create(profile, length, 0, &info, NULL) == MVP_INVALID_ARGUMENT);
    const char *rejected[] = {"up /tmp/must-not-run\n", "plugin /tmp/must-not-load\n",
        "config /tmp/must-not-read\n", "auth-user-pass /tmp/passwords\n", "dev tap\n",
        "ca /tmp/certificate\n", "remote bad_name.example 1194\n", "compress lz4\n",
        "<connection>\nremote 198.51.100.1 1194\n</connection>\n", "cipher BF-CBC\n", "cipher none\n",
        "auth MD5\n", "data-ciphers AES-256-GCM:BF-CBC\n", "data-ciphers AES-256-GCM::AES-128-CBC\n",
        "tun-mtu 1279\n", "tun-mtu 1501\n", "tun-mtu 01400\n", "tun-mtu\n", "mssfix\n", "mssfix 0\n",
        "mssfix 575\n", "mssfix 1501\n", "mssfix 1400 both\n", "tun-mtu-max 1400\n",
        "tun-mtu 1400\ntun-mtu 1400\n",
        "comp-lzo\n", "comp-lzo yes\n", "comp-lzo adaptive\n", "compress lzo\n", "compress stub extra\n",
        "comp-lzo no\ncompress stub\n", "reneg-sec 0\n", "reneg-sec 299\n", "reneg-sec 43201\n", "reneg-sec\n",
        "ping-restart 19\n", "ping-restart 601\n", "server-poll-timeout 4\n", "server-poll-timeout 121\n",
        "push-peer-info extra\n", "crl-verify /tmp/list\n", "tls-crypt-v2 /tmp/key\n", "pull-filter ignore route\n",
        // The controller does these itself and takes them out first.
        "remote-random\n", "remote-random-hostname\n", "http-proxy 192.0.2.8 3128\n", "socks-proxy 192.0.2.8 1080\n"};
    uint8_t altered[262145];
    for (size_t i=0; i<sizeof(rejected)/sizeof(rejected[0]); ++i) {
        size_t prefix = strlen(rejected[i]);
        memcpy(altered, rejected[i], prefix); memcpy(altered+prefix, profile, length);
        CHECK(mvp_ovpn_create(altered, prefix+length, 0, &info, &client) != MVP_OK && !client);
    }
    // Rust admits AES-CBC/SHA1 only with per-profile consent; the engine accepts it.
    const char *legacy_option = "cipher AES-128-CBC\ndata-ciphers AES-128-CBC:AES-256-GCM\nauth SHA1\n";
    size_t prefix = strlen(legacy_option);
    memcpy(altered, legacy_option, prefix); memcpy(altered+prefix, profile, length);
    CHECK(mvp_ovpn_create(altered, prefix+length, 0, &info, &client) == MVP_OK && client);
    CHECK(mvp_ovpn_destroy(client) == MVP_OK);
    client = NULL;
    // Packet-size options in the canonical form the Rust importer stores.
    const char *packet_options = "tun-mtu \"1400\"\nmssfix \"1360\" \"mtu\"\n";
    prefix = strlen(packet_options);
    memcpy(altered, packet_options, prefix); memcpy(altered+prefix, profile, length);
    CHECK(mvp_ovpn_create(altered, prefix+length, 0, &info, &client) == MVP_OK && client);
    CHECK(mvp_ovpn_destroy(client) == MVP_OK);
    client = NULL;
    const char *tuned[] = {"comp-lzo \"no\"\n", "compress\n", "compress \"stub\"\n", "compress \"stub-v2\"\n",
        "reneg-sec \"43200\"\nping-restart \"60\"\nserver-poll-timeout \"120\"\npush-peer-info\n", "reneg-sec \"300\"\n"};
    for (size_t i=0; i<sizeof(tuned)/sizeof(tuned[0]); ++i) {
        prefix = strlen(tuned[i]);
        memcpy(altered, tuned[i], prefix); memcpy(altered+prefix, profile, length);
        CHECK(mvp_ovpn_create(altered, prefix+length, 0, &info, &client) == MVP_OK && client);
        CHECK(mvp_ovpn_destroy(client) == MVP_OK);
        client = NULL;
    }
    const char *challenge_option = "static-challenge \"One-time test code\" 1\n";
    prefix = strlen(challenge_option);
    memcpy(altered, challenge_option, prefix); memcpy(altered+prefix, profile, length);
    CHECK(mvp_ovpn_create(altered, prefix+length, 0, &info, &client) == MVP_OK);
    CHECK(info.static_challenge && info.challenge_echo && info.requires_password);
    mvp_auth_offer auth;
    CHECK(mvp_ovpn_auth_read(client, &auth) == MVP_OK);
    CHECK(auth.state == MVP_AUTH_STATIC && auth.generation == 1 && auth.echo && auth.response_required);
    CHECK(auth.prompt_length == strlen("One-time test code") && !memcmp(auth.prompt, "One-time test code", auth.prompt_length));
    CHECK(mvp_ovpn_credentials(client, user, sizeof(user)-1, pass, sizeof(pass)-1, NULL, 0) == MVP_INVALID_ARGUMENT);
    const uint8_t answer[] = "123456";
    CHECK(mvp_ovpn_credentials(client, user, sizeof(user)-1, pass, sizeof(pass)-1, answer, sizeof(answer)-1) == MVP_OK);
    CHECK(mvp_ovpn_credentials(client, user, sizeof(user)-1, pass, sizeof(pass)-1, answer, sizeof(answer)-1) == MVP_INVALID_STATE);
    CHECK(mvp_ovpn_auth_read(client, &auth) == MVP_OK && auth.state == MVP_AUTH_CONSUMED && !auth.prompt_length);
    CHECK(mvp_ovpn_destroy(client) == MVP_OK);
    memset(&auth, 0xff, sizeof(auth));
    CHECK(mvp_ovpn_auth_read(NULL, &auth) == MVP_INVALID_ARGUMENT && !auth.state && !auth.generation && !auth.prompt[0]);
    CHECK(mvp_ovpn_auth_read(NULL, NULL) == MVP_INVALID_ARGUMENT);

    client = create(profile, length);
    mvp_transport_target target = {{4, {198, 51, 100, 1}}, 1194, MVP_TRANSPORT_UDP};
    CHECK(mvp_ovpn_transport_pin(client, &target) == MVP_OK);
    CHECK(mvp_ovpn_transport_pin(client, &target) == MVP_INVALID_STATE);
    // A proxy needs a TCP remote, and one selection stands.
    mvp_proxy proxy; memset(&proxy, 0, sizeof(proxy));
    proxy.target.remote.family = 4; proxy.target.remote.bytes[0] = 192; proxy.target.remote.bytes[2] = 2;
    proxy.target.remote.bytes[3] = 8; proxy.target.port = 3128; proxy.target.protocol = MVP_TRANSPORT_TCP;
    CHECK(mvp_ovpn_transport_pin_proxy(NULL, &proxy) == MVP_INVALID_ARGUMENT);
    CHECK(mvp_ovpn_transport_pin_proxy(client, NULL) == MVP_INVALID_ARGUMENT);
    CHECK(mvp_ovpn_transport_pin_proxy(client, &proxy) == MVP_INVALID_STATE);
    // Each platform has exactly one socket and one TUN approval path.
    mvp_wintun_io no_session; memset(&no_session, 0, sizeof(no_session));
    no_session.size = sizeof(no_session);
    int32_t lent = 0;
    CHECK(mvp_ovpn_transport_lend(client, 1, NULL) == MVP_INVALID_ARGUMENT);
    CHECK(mvp_ovpn_transport_lend(client, 0, &lent) == MVP_INVALID_ARGUMENT && lent == -1);
    CHECK(mvp_ovpn_transport_approve_protected(client, 0) == MVP_INVALID_ARGUMENT);
    CHECK(mvp_ovpn_tun_approve_packets(client, 1, -1) == MVP_INVALID_ARGUMENT);
#if defined(MVP_OVPN_PHONE)
    const int phone_result = MVP_INVALID_STATE;
#else
    const int phone_result = MVP_UNSUPPORTED;
#endif
    lent = 0;
    CHECK(mvp_ovpn_transport_lend(client, 1, &lent) == phone_result && lent == -1);
    CHECK(mvp_ovpn_transport_approve_protected(client, 1) == phone_result);
    CHECK(mvp_ovpn_tun_approve_packets(client, 1, 0) == phone_result);
#if defined(MVP_OVPN_PHONE)
    CHECK(mvp_ovpn_transport_approve(client, 1, 1) == MVP_UNSUPPORTED);
    CHECK(mvp_ovpn_transport_approve_interface(client, 1, 1) == MVP_UNSUPPORTED);
    CHECK(mvp_ovpn_tun_approve(client, 1, 0) == MVP_UNSUPPORTED);
    CHECK(mvp_ovpn_tun_approve_wintun(client, 1, &no_session) == MVP_UNSUPPORTED);
#elif defined(_WIN32)
    CHECK(mvp_ovpn_transport_approve(client, 1, 1) == MVP_UNSUPPORTED);
    CHECK(mvp_ovpn_transport_approve_interface(client, 1, 0) == MVP_INVALID_ARGUMENT);
    CHECK(mvp_ovpn_transport_approve_interface(client, 1, 1) == MVP_INVALID_STATE);
    CHECK(mvp_ovpn_tun_approve_wintun(client, 1, &no_session) == MVP_INVALID_ARGUMENT);
#elif defined(__APPLE__)
    // macOS binds an interface like Windows and lends a utun descriptor like Linux.
    CHECK(mvp_ovpn_transport_approve(client, 1, 1) == MVP_UNSUPPORTED);
    CHECK(mvp_ovpn_transport_approve_interface(client, 1, 0) == MVP_INVALID_ARGUMENT);
    CHECK(mvp_ovpn_transport_approve_interface(client, 1, 1) == MVP_INVALID_STATE);
    CHECK(mvp_ovpn_tun_approve(client, 1, 0) == MVP_INVALID_STATE);
    CHECK(mvp_ovpn_tun_approve_wintun(client, 1, &no_session) == MVP_UNSUPPORTED);
#else
    CHECK(mvp_ovpn_transport_approve_interface(client, 1, 1) == MVP_UNSUPPORTED);
    CHECK(mvp_ovpn_tun_approve_wintun(client, 1, &no_session) == MVP_UNSUPPORTED);
#endif
    mvp_snapshot snapshot;
    CHECK(mvp_ovpn_snapshot(client, &snapshot) == MVP_OK && snapshot.phase == MVP_READY && !snapshot.stats_available);
    CHECK(mvp_ovpn_start(client) == MVP_INVALID_STATE); // credentials must precede connect
    CHECK(mvp_ovpn_credentials(client, user, sizeof(user)-1, pass, sizeof(pass)-1, answer, sizeof(answer)-1) == MVP_INVALID_ARGUMENT);
    CHECK(mvp_ovpn_credentials(client, NULL, 1, pass, sizeof(pass)-1, NULL, 0) == MVP_INVALID_ARGUMENT);
    credentials(client);
    CHECK(mvp_ovpn_start(client) == MVP_OK);
    CHECK(mvp_ovpn_transport_pin(client, &target) == MVP_INVALID_STATE);
    CHECK(mvp_ovpn_start(client) == MVP_INVALID_STATE);
    CHECK(mvp_ovpn_credentials(client, user, sizeof(user)-1, pass, sizeof(pass)-1, NULL, 0) == MVP_INVALID_STATE);
    // Wait for actual engine callbacks and a sampled counter snapshot, not just thread creation.
    for (int i=0; i<150; ++i) {
        CHECK(mvp_ovpn_snapshot(client, &snapshot) == MVP_OK);
        if ((snapshot.event_count && snapshot.stats_available) || snapshot.phase == MVP_FAILED) break;
        delay();
    }
    CHECK(snapshot.event_count);
    CHECK(!snapshot.connected && !snapshot.connection_generation);
#ifdef MVP_OVPN_TEST_TRANSPORT
    CHECK(snapshot.phase == MVP_RUNNING && snapshot.stats_available);
#else
    // Restricted hosts may reject socket creation before socket_protect runs.
    CHECK(snapshot.phase == MVP_RUNNING || snapshot.phase == MVP_FAILED);
#endif
    CHECK(!snapshot.tun_bytes_in && !snapshot.tun_bytes_out && !snapshot.transport_bytes_out);
    const int was_running = snapshot.phase == MVP_RUNNING;
    CHECK(mvp_ovpn_cancel(client) == MVP_OK);
    for (int i=0; i<100; ++i) {
        CHECK(mvp_ovpn_snapshot(client, &snapshot) == MVP_OK);
        if (snapshot.phase != MVP_RUNNING) break;
        delay();
    }
    CHECK(snapshot.phase == (was_running ? MVP_CANCELLED : MVP_FAILED));
    CHECK(mvp_ovpn_destroy(client) == MVP_OK);
    // Exercise cancellation before start, racing with attachment, and join-on-destroy.
    for (int i=0; i<40; ++i) {
        client = create(profile, length); credentials(client);
        if (i%2 == 0) CHECK(mvp_ovpn_cancel(client) == MVP_OK);
        CHECK(mvp_ovpn_start(client) == MVP_OK);
        CHECK(mvp_ovpn_destroy(client) == MVP_OK);
    }
    CHECK(mvp_ovpn_destroy(NULL) == MVP_OK);
#ifdef MVP_OVPN_TEST_TRANSPORT
    // Challenge fixtures run through the native event callback on Core's reactor.
    for (uint32_t fixture = 1; fixture <= 5; ++fixture) {
        client = create(profile, length); credentials(client);
        CHECK(mvp_ovpn_test_prepare_auth(client, fixture) == MVP_OK);
        CHECK(mvp_ovpn_test_prepare_tun(client, 1) == MVP_INVALID_STATE);
        CHECK(mvp_ovpn_start(client) == MVP_OK);
        for (int i = 0; i < 150; ++i) {
            CHECK(mvp_ovpn_snapshot(client, &snapshot) == MVP_OK);
            if (fixture == 4) {
                CHECK(mvp_ovpn_auth_read(client, &auth) == MVP_OK);
                if (auth.state == MVP_AUTH_WAITING) break;
            }
            if (snapshot.phase != MVP_RUNNING) break;
            delay();
        }
        CHECK(snapshot.phase == (fixture == 4 ? MVP_RUNNING : MVP_FAILED));
        CHECK(mvp_ovpn_auth_read(client, &auth) == MVP_OK);
        const uint32_t state = fixture <= 2 ? MVP_AUTH_DYNAMIC : fixture == 3 ? MVP_AUTH_INVALID : fixture == 4 ? MVP_AUTH_WAITING : MVP_AUTH_NONE;
        CHECK(auth.state == state);
        if (fixture <= 2) {
            mvp_ovpn *target = create(profile, length);
            CHECK(auth.generation && auth.prompt_length && auth.response_required == (fixture == 1));
            CHECK(mvp_ovpn_auth_reply(client, auth.generation, target, answer, sizeof(answer)-1) == MVP_INVALID_STATE);
            CHECK(mvp_ovpn_auth_join(client, auth.generation + 1) == MVP_INVALID_STATE);
            CHECK(mvp_ovpn_auth_join(client, auth.generation) == MVP_OK);
            CHECK(mvp_ovpn_auth_join(client, auth.generation) == MVP_OK);
            CHECK(mvp_ovpn_auth_reply(client, auth.generation + 1, target, answer, sizeof(answer)-1) == MVP_INVALID_STATE);
            if (fixture == 1) CHECK(mvp_ovpn_auth_reply(client, auth.generation, target, NULL, 0) == MVP_INVALID_ARGUMENT);
            const uint64_t generation = auth.generation;
            CHECK(mvp_ovpn_auth_reply(client, generation, target, fixture == 1 ? answer : NULL, fixture == 1 ? sizeof(answer)-1 : 0) == MVP_OK);
            CHECK(mvp_ovpn_auth_reply(client, generation, target, answer, sizeof(answer)-1) == MVP_INVALID_STATE);
            CHECK(mvp_ovpn_auth_join(client, generation) == MVP_INVALID_STATE);
            CHECK(mvp_ovpn_auth_read(client, &auth) == MVP_OK && auth.state == MVP_AUTH_CONSUMED && !auth.prompt_length);
            CHECK(mvp_ovpn_test_auth_credentials(target, fixture) == MVP_OK);
            CHECK(mvp_ovpn_destroy(client) == MVP_OK);
            CHECK(mvp_ovpn_start(target) == MVP_OK); // Native transfer supplied credentials.
            CHECK(mvp_ovpn_destroy(target) == MVP_OK);
        } else {
            CHECK(!auth.prompt_length && !auth.echo && !auth.response_required);
            CHECK(mvp_ovpn_destroy(client) == MVP_OK);
        }
    }
    // Exercise proposal rejection/cancellation on Core's reactor under the
    // native sanitizers as well as through the separately built Rust caller.
    for (int iteration = 0; iteration < 6; ++iteration) {
        const int mode = iteration % 3;
        const uint32_t fixture = 1 + iteration / 3;
        client = create(profile, length); credentials(client);
        CHECK(mvp_ovpn_test_prepare_tun(client, 0) == MVP_INVALID_ARGUMENT);
        CHECK(mvp_ovpn_test_prepare_tun(client, 3) == MVP_INVALID_ARGUMENT);
        CHECK(mvp_ovpn_test_prepare_tun(client, fixture) == MVP_OK);
        CHECK(mvp_ovpn_start(client) == MVP_OK);
        mvp_tun_offer offer;
        for (int i = 0; i < 150; ++i) {
            CHECK(mvp_ovpn_tun_read(client, &offer) == MVP_OK);
            if (offer.state == MVP_TUN_REVIEW) break;
            CHECK(offer.state == MVP_TUN_EMPTY || offer.state == MVP_TUN_BUILDING);
            delay();
        }
        CHECK(offer.state == MVP_TUN_REVIEW && offer.address_count == 2 && offer.route_count == (fixture == 1 ? 3u : 2u) && offer.dns_count == 2);
        if (mode == 2) { CHECK(mvp_ovpn_destroy(client) == MVP_OK); continue; }
        if (mode == 0) CHECK(mvp_ovpn_tun_reject(client, offer.generation) == MVP_OK);
        else CHECK(mvp_ovpn_cancel(client) == MVP_OK);
        for (int i = 0; i < 100; ++i) {
            CHECK(mvp_ovpn_snapshot(client, &snapshot) == MVP_OK);
            if (snapshot.phase != MVP_RUNNING) break;
            delay();
        }
        CHECK(snapshot.phase == (mode == 0 ? MVP_FAILED : MVP_CANCELLED));
        CHECK(mvp_ovpn_tun_read(client, &offer) == MVP_OK && !offer.address_count && !offer.route_count);
        CHECK(offer.state == (mode == 0 ? MVP_TUN_REJECTED : MVP_TUN_CANCELLED));
        CHECK(mvp_ovpn_destroy(client) == MVP_OK);
    }
#endif
    puts("OpenVPN C ABI: validation, credentials, challenges, callbacks, statistics, cancellation, and join passed.");
    return 0;
}
