#include "sha.h"
#include "words.h"

#include <cstring>
#include <stdexcept>

H digest(const std::vector<uint8_t>& message)
{
    H state;
    std::size_t offset = 0;
    while (message.size() - offset >= 128) {
        Sha512 block{};
        std::memcpy(block.data(), message.data() + offset, block.size());
        state = compress(block, state);
        offset += block.size();
    }

    Sha512 tail{};
    const std::size_t remainder = message.size() - offset;
    if (remainder != 0) {
        std::memcpy(tail.data(), message.data() + offset, remainder);
    }

    const uint64_t byte_count = static_cast<uint64_t>(message.size());
    const auto padding_blocks = pad(tail, remainder, byte_count >> 61, byte_count << 3);
    for (const auto& block : padding_blocks) {
        state = compress(block, state);
    }

    return state;
}


H compress(const Sha512& block, H state)
{
    const auto words = prepare_words(&block);

    uint64_t a = state.a;
    uint64_t b = state.b;
    uint64_t c = state.c;
    uint64_t d = state.d;
    uint64_t e = state.e;
    uint64_t f = state.f;
    uint64_t g = state.g;
    uint64_t h = state.h;

    for (std::size_t i = 0; i < 80; ++i) {
        const uint64_t S1 = big_sigma1(e);
        const uint64_t ch = choose(e, f, g);
        const uint64_t temp1 = h + S1 + ch + K[i] + words[i];
        const uint64_t S0 = big_sigma0(a);
        const uint64_t maj = majority(a, b, c);
        const uint64_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state.a += a;
    state.b += b;
    state.c += c;
    state.d += d;
    state.e += e;
    state.f += f;
    state.g += g;
    state.h += h;

    return state;
}

std::vector<Sha512> pad(const Sha512& message, std::size_t byte_length,
                        uint64_t bit_length_high, uint64_t bit_length_low)
{
    if (byte_length >= 128) {
        throw std::invalid_argument("SHA-512 partial block length must be less than 128");
    }

    const std::size_t block_count = byte_length < 112 ? 1 : 2;
    std::vector<Sha512> blocks(block_count);

    std::memcpy(blocks[0].data(), message.data(), byte_length);
    blocks[0][byte_length] = 0x80;

    const std::size_t last_block = block_count - 1;
    for (std::size_t i = 0; i < 8; ++i) {
        blocks[last_block][112 + i] =
            static_cast<uint8_t>(bit_length_high >> (56 - 8 * i));
        blocks[last_block][120 + i] =
            static_cast<uint8_t>(bit_length_low >> (56 - 8 * i));
    }

    return blocks;
}

uint64_t rotr(uint64_t value, unsigned int shift)
{
    shift %= 64;
    if (shift == 0) {
        return value;
    }
    return (value >> shift) | (value << (64 - shift));
}

uint64_t choose(uint64_t x, uint64_t y, uint64_t z)
{
    return (x & y) ^ (~x & z);
}

uint64_t majority(uint64_t x, uint64_t y, uint64_t z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}

uint64_t big_sigma0(uint64_t value)
{
    return rotr(value, 28) ^ rotr(value, 34) ^ rotr(value, 39);
}

uint64_t big_sigma1(uint64_t value)
{
    return rotr(value, 14) ^ rotr(value, 18) ^ rotr(value, 41);
}
