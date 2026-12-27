// Replays a fuzz target's corpus and simple mutations of it, without Clang.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
namespace {
size_t cases = 0;
void run(const std::string &input) {
    LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(input.data()), input.size());
    ++cases;
}
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    for (const auto &entry : std::filesystem::directory_iterator(argv[1])) {
        std::ifstream file(entry.path(), std::ios::binary);
        const std::string seed{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
        if (file.bad()) return 1;
        run(seed);
        for (size_t i = 0; i < seed.size(); ++i) {
            run(seed.substr(0, i));
            for (const char replacement : {'\0', ',', ' ', '"', '\\', '\r', '\n', '9', static_cast<char>(seed[i] ^ 0x80)}) {
                auto changed = seed;
                changed[i] = replacement;
                run(changed);
            }
        }
    }
    std::printf("Corpus mutation smoke: %zu cases.\n", cases);
    return cases ? 0 : 1;
}
