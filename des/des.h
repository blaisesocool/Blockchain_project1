#pragma once
#include <cstdint>

namespace des
{
    uint64_t encrypt_block(uint64_t x, uint64_t key);

    uint64_t decrypt_block(uint64_t x, uint64_t key);

}
