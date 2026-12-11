#include "sha.h"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

namespace {

std::string hash_to_hex(const H& hash)
{
    std::ostringstream result;
    result << std::hex << std::setfill('0');
    for (uint64_t word : {hash.a, hash.b, hash.c, hash.d,
                          hash.e, hash.f, hash.g, hash.h}) {
        result << std::setw(16) << word;
    }
    return result.str();
}

bool has_leading_hex_zeros(const H& hash, unsigned int target_zeros)
{
    const uint64_t words[] = {
        hash.a, hash.b, hash.c, hash.d, hash.e, hash.f, hash.g, hash.h
    };
    const unsigned int full_bytes = target_zeros / 2;

    for (unsigned int i = 0; i < full_bytes; ++i) {
        const unsigned int word_index = i / 8;
        const unsigned int byte_index = i % 8;
        const auto byte = static_cast<uint8_t>(
            words[word_index] >> (56 - 8 * byte_index));
        if (byte != 0) {
            return false;
        }
    }

    if (target_zeros % 2 != 0) {
        const unsigned int byte_index = full_bytes;
        const auto byte = static_cast<uint8_t>(
            words[byte_index / 8] >> (56 - 8 * (byte_index % 8)));
        if ((byte & 0xf0) != 0) {
            return false;
        }
    }

    return true;
}

bool parse_difficulty(const char* text, unsigned int& difficulty)
{
    const std::string value(text);
    const char* begin = value.data();
    const char* end = begin + value.size();
    const auto result = std::from_chars(begin, end, difficulty);
    return result.ec == std::errc{} && result.ptr == end && difficulty <= 128;
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0]
                  << " <difficulty> [difficulty ...]\n"
                  << "Each difficulty is leading zero hex digits (0-128); "
                     "each stage chains from the previous result.\n";
        return 1;
    }

    std::vector<unsigned int> difficulties;
    difficulties.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
        unsigned int difficulty = 0;
        if (!parse_difficulty(argv[i], difficulty)) {
            std::cerr << "Invalid difficulty '" << argv[i]
                      << "': expected an integer from 0 to 128.\n";
            return 1;
        }
        difficulties.push_back(difficulty);
    }

    std::string chain_input = "puzzle_challenge_";
    for (std::size_t stage = 0; stage < difficulties.size(); ++stage) {
        const unsigned int difficulty = difficulties[stage];
        std::cout << "Stage " << (stage + 1) << "/" << difficulties.size()
                  << ": searching for " << difficulty
                  << " leading hex zero(s)...\n";

        const auto start_time = std::chrono::steady_clock::now();
        bool solved = false;
        for (uint64_t nonce = 0; ; ++nonce) {
            const std::string attempt = chain_input + std::to_string(nonce);
            const std::vector<uint8_t> message(attempt.begin(), attempt.end());
            const H hash = digest(message);

            if (has_leading_hex_zeros(hash, difficulty)) {
                const auto end_time = std::chrono::steady_clock::now();
                const std::chrono::duration<double> elapsed = end_time - start_time;
                const std::string hash_hex = hash_to_hex(hash);

                std::cout << "  Time:  " << elapsed.count() << " seconds\n"
                          << "  Input: " << attempt << '\n'
                          << "  Nonce: " << nonce << '\n'
                          << "  Hash:  " << hash_hex << '\n';

                chain_input = attempt + ":" + hash_hex + ":";
                solved = true;
                break;
            }

            if (nonce == std::numeric_limits<uint64_t>::max()) {
                break;
            }
        }

        if (!solved) {
            std::cerr << "No nonce found for stage " << (stage + 1) << ".\n";
            return 2;
        }
    }

    return 0;
}
