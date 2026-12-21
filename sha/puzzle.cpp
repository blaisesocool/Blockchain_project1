#include "sha.h"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <random>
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

std::string random_id()
{
    std::random_device source;
    std::seed_seq seed{source(), source(), source(), source()};
    std::mt19937_64 generator(seed);

    std::ostringstream result;
    result << std::hex << std::setfill('0') << std::setw(16) << generator();
    return result.str();
}

bool has_leading_zero_bits(const H& hash, unsigned int target_bits)
{
    const uint64_t words[] = {
        hash.a, hash.b, hash.c, hash.d, hash.e, hash.f, hash.g, hash.h
    };
    const unsigned int full_words = target_bits / 64;

    for (unsigned int i = 0; i < full_words; ++i) {
        if (words[i] != 0) {
            return false;
        }
    }

    const unsigned int remaining_bits = target_bits % 64;
    if (remaining_bits != 0 &&
        (words[full_words] >> (64 - remaining_bits)) != 0) {
        return false;
    }

    return true;
}

bool parse_difficulty(const char* text, unsigned int& difficulty)
{
    const std::string value(text);
    const char* begin = value.data();
    const char* end = begin + value.size();
    const auto result = std::from_chars(begin, end, difficulty);
    if (result.ec != std::errc{}) {
        return false;
    }
    if (result.ptr != end) {
        return false;
    }
    if (difficulty > 512) {
        return false;
    }
    return true;
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc != 2 && argc != 3) {
        std::cerr << "Usage: " << argv[0]
                  << " <difficulty> [end_difficulty]\n"
                  << "Provide one difficulty or an inclusive range of "
                     "leading zero bits (0-512). Each stage uses the same "
                     "random ID independently.\n";
        return 1;
    }

    unsigned int first_difficulty = 0;
    if (!parse_difficulty(argv[1], first_difficulty)) {
        std::cerr << "Invalid difficulty '" << argv[1]
                  << "': expected an integer from 0 to 512.\n";
        return 1;
    }

    unsigned int last_difficulty = first_difficulty;
    if (argc == 3 && !parse_difficulty(argv[2], last_difficulty)) {
        std::cerr << "Invalid difficulty '" << argv[2]
                  << "': expected an integer from 0 to 512.\n";
        return 1;
    }
    if (last_difficulty < first_difficulty) {
        std::cerr << "Invalid range: end difficulty must be greater than "
                     "or equal to start difficulty.\n";
        return 1;
    }

    std::vector<unsigned int> difficulties;
    difficulties.reserve(static_cast<std::size_t>(
        last_difficulty - first_difficulty + 1));
    for (unsigned int difficulty = first_difficulty;
         difficulty <= last_difficulty; ++difficulty) {
        difficulties.push_back(difficulty);
    }

    const std::string id = random_id();
    std::cout << "ID: " << id << '\n';

    for (std::size_t stage = 0; stage < difficulties.size(); ++stage) {
        const unsigned int difficulty = difficulties[stage];
        std::cout << "Stage " << (stage + 1) << "/" << difficulties.size()
                  << ": searching for " << difficulty
                  << " leading zero bit(s)...\n";

        const auto start_time = std::chrono::steady_clock::now();
        bool solved = false;
        for (uint64_t nonce = 0; ; ++nonce) {
            const std::string attempt = id + std::to_string(nonce);
            const std::vector<uint8_t> message(attempt.begin(), attempt.end());
            const H hash = digest(message);

            if (has_leading_zero_bits(hash, difficulty)) {
                const auto end_time = std::chrono::steady_clock::now();
                const std::chrono::duration<double> elapsed = end_time - start_time;
                const std::string hash_hex = hash_to_hex(hash);

                std::cout << "  Time:  " << elapsed.count() << " seconds\n"
                          << "  Input: " << attempt << '\n'
                          << "  Nonce: " << nonce << '\n'
                          << "  Hash:  " << hash_hex << '\n';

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
