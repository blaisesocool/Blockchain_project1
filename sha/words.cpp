#include "words.h"
#include "sha.h"

uint64_t small_sigma0(uint64_t value)
{
    return rotr(value,1) ^ rotr(value, 8) ^ (value >> 7);
}

uint64_t small_sigma1(uint64_t value)
{
    return rotr(value, 19) ^ rotr(value, 61) ^ (value >> 6);
}


Words prepare_words(const Sha512* block)
{
    Words words{};
    for (std::size_t i = 0; i < 16; ++i) {
        words[i] = (static_cast<uint64_t>((*block)[i * 8]) << 56) |
                   (static_cast<uint64_t>((*block)[i * 8 + 1]) << 48) |
                   (static_cast<uint64_t>((*block)[i * 8 + 2]) << 40) |
                   (static_cast<uint64_t>((*block)[i * 8 + 3]) << 32) |
                   (static_cast<uint64_t>((*block)[i * 8 + 4]) << 24) |
                   (static_cast<uint64_t>((*block)[i * 8 + 5]) << 16) |
                   (static_cast<uint64_t>((*block)[i * 8 + 6]) << 8) |
                   static_cast<uint64_t>((*block)[i * 8 + 7]);
    }

    for (std::size_t i = 16; i < words.size(); ++i) {
        const uint64_t s0 = small_sigma0(words[i - 15]);
        const uint64_t s1 = small_sigma1(words[i - 2]);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }

    return words;
}
