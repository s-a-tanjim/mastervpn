#include "adapter.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
namespace {
void require(bool condition) { if (!condition) std::abort(); }
size_t cases = 0;
void run(const std::string &input) {
    require(LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(input.data()), input.size()) == 0);
    ++cases;
}
void accepted(const std::string &input, bool challenge) {
    pyxis_profile_info info{};
    pyxis_ovpn *client = nullptr;
    require(pyxis_ovpn_create(reinterpret_cast<const uint8_t *>(input.data()), input.size(), 0, &info, &client) == PYXIS_OK);
    require(client && info.requires_password && bool(info.static_challenge) == challenge);
    require(pyxis_ovpn_destroy(client) == PYXIS_OK);
    run(input);
}
}

int main(int argc, char **argv) {
    require(argc == 2);
    std::ifstream file(argv[1], std::ios::binary);
    require(file.is_open());
    const std::string seed{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    require(!file.bad() && !seed.empty() && seed.size() < 4096);
    accepted(seed, false);
    accepted("static-challenge \"Synthetic code\" 1\n" + seed, true);
    accepted("tun-mtu 1360\nmssfix 1300 fixed\n" + seed, false);
    auto hostname = seed;
    const auto remote = hostname.find("remote 198.51.100.1 1194");
    require(remote != std::string::npos);
    hostname.replace(remote, std::string("remote 198.51.100.1 1194").size(), "remote vpn.example.invalid 1194");
    accepted(hostname, false);
    // Deterministic corpus smoke, not a substitute for coverage-guided fuzzing.
    run("");
    for (size_t i = 0; i < seed.size(); ++i) {
        run(seed.substr(0, i));
        auto changed = seed;
        changed[i] = '\0';
        run(changed);
        changed[i] = static_cast<char>(static_cast<unsigned char>(seed[i]) ^ 0x80);
        run(changed);
        changed = seed;
        changed.erase(i, 1);
        run(changed);
    }
    for (const auto *prefix : {"up /must-not-run\n", "plugin /must-not-load\n",
            "config /must-not-read\n", "ca /must-not-read\n", "<ca>\n", "</ca>\n",
            "remote [::1] 0\n", "remote 192.0.2.1 65536\n", "proto tcp-server\n",
            "static-challenge \"unterminated\n", "static-challenge \"code\" 2\n",
            "auth-user-pass /must-not-read\n", "\xef\xbb\xbf"}) {
        run(prefix + seed);
    }
    // Regression: truncated UTF-8 at the end of an option read past Core's buffer.
    run("#auth-user-pass /must-not-reoconf\xe2\xe2\xe2\xe2" "zcC/UUZTEQxCsdNceYvmkAA==\n"
        "-----END CERroto udp\nst-key\xe2\xe2\xe2\xe2\xe2\xe2\xe2\xe2\xe2");
    for (const auto *tail : {"\xe2", "\xe2\x82", "\xf0\x9f\x98", "\xc3"})
        run(seed + "setenv UV_PYXIS_TRUNCATED " + std::string(40, 'x') + tail + "\n");
    for (size_t length : {size_t{1023}, size_t{1024}, size_t{1025}, size_t{4096}, size_t{4097}})
        run("static-challenge \"" + std::string(length, 'x') + "\" 1\n" + seed);
    for (size_t length : {size_t{256 * 1024 - 1}, size_t{256 * 1024}, size_t{256 * 1024 + 1}}) {
        auto large = seed + "\n#";
        large.resize(length, 'x');
        run(large);
    }
    std::printf("Native profile mutation smoke: %zu cases, 4 accepted seeds.\n", cases);
}
