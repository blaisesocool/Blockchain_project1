#pragma once
#include <array>
#include <cstdint>

namespace des
{
    uint64_t encrypt_block(uint64_t x, std::array<uint64_t, 16> subkeys);

    uint64_t decrypt_block(uint64_t x, std::array<uint64_t, 16> subkeys);

}
